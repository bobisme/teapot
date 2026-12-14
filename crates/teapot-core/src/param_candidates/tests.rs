//! Tests of the candidate harvest (bn-39uj).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write as _;

use super::*;

const ALL: &[PointClass] = &[
    PointClass::Query,
    PointClass::Body,
    PointClass::Header,
    PointClass::Cookie,
];

fn js_headers() -> Headers {
    Headers::from_iter([("Content-Type", "text/javascript")])
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).expect("gzip");
    encoder.finish().expect("gzip")
}

/// A harvest of `classes` over `observed` rows and `scripts` (flow ID and
/// JavaScript text), under `budget`.
fn run(
    classes: &[PointClass],
    budget: Budget,
    observed: &[(Location, &str)],
    scripts: &[(u64, &str)],
) -> CandidateSet {
    let mut harvest = Harvest::new(classes, budget).expect("classes");
    for &(location, name) in observed {
        harvest.observe(location, name);
    }
    let mut scripts_phase = harvest.scripts();
    let headers = js_headers();
    for &(flow, text) in scripts {
        scripts_phase.script(Script {
            flow: FlowId(flow),
            headers: &headers,
            body: text.as_bytes(),
            capture_complete: true,
        });
    }
    scripts_phase.finish()
}

fn find<'a>(set: &'a CandidateSet, class: PointClass, name: &str) -> Option<&'a Candidate> {
    set.of(class).find(|c| c.name == name)
}

fn names(set: &CandidateSet, class: PointClass) -> Vec<String> {
    set.of(class).map(|c| c.name.clone()).collect()
}

fn refused(set: &CandidateSet, source: Source, reason: Refusal) -> u64 {
    set.refused
        .iter()
        .find(|r| r.source == source && r.reason == reason)
        .map_or(0, |r| r.count)
}

/// What the set says, without the flow IDs (which depend on capture order).
fn shape_of(set: &CandidateSet) -> Vec<(PointClass, String, Sources)> {
    set.candidates
        .iter()
        .map(|c| (c.class, c.name.clone(), c.sources))
        .collect()
}

// --- the bundled list ---------------------------------------------------

#[test]
fn the_list_header_names_its_version_date_licence_provenance_and_count() {
    let header: Vec<&str> = word_list_header().collect();
    assert!(
        header[0].starts_with(&format!("{}:", WORD_LIST.name)),
        "{header:?}"
    );
    assert!(header.contains(&format!("Version: {}", WORD_LIST.version).as_str()));
    assert!(header.contains(&format!("Date: {}", WORD_LIST.date).as_str()));
    assert!(
        header
            .iter()
            .any(|l| l.starts_with(&format!("Licence: {},", WORD_LIST.license))),
        "{header:?}"
    );
    assert!(header.iter().any(|l| l.contains("written for teapot")));
    assert!(
        header.contains(&format!("Count: {}", bundled().len()).as_str()),
        "{header:?}"
    );
    assert!(!bundled().is_empty());
    // The licence file beside it says the same licence.
    let licence = include_str!("../../wordlists/param-names.LICENSE");
    assert!(licence.contains(&format!("SPDX-License-Identifier: {}", WORD_LIST.license)));
    assert!(WORD_LIST.path.ends_with("wordlists/param-names.txt"));
}

#[test]
fn the_notices_name_the_list_its_version_and_its_licence() {
    // THIRD-PARTY-NOTICES is generated from about.hbs (`just notices`);
    // both must name this version of the list, its licence and its path.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let line = format!(
        "{} version {} ({}), licence {}.",
        WORD_LIST.name, WORD_LIST.version, WORD_LIST.date, WORD_LIST.license
    );
    for file in ["about.hbs", "THIRD-PARTY-NOTICES"] {
        let text = std::fs::read_to_string(root.join(file)).expect(file);
        let (_, section) = text
            .split_once("SECTION 6: TEAPOT PARAMETER WORD LIST (BUNDLED IN THE BINARY)")
            .expect(file);
        assert!(section.lines().any(|l| l == line), "{file}: {line}");
        assert!(section.contains(WORD_LIST.path), "{file}");
        assert!(section.contains("wordlists/param-names.LICENSE"), "{file}");
    }
}

#[test]
fn every_bundled_name_passes_the_rule_once() {
    let list = bundled();
    assert!(
        list.params.len() > 300 && list.headers.len() > 40,
        "{}",
        list.len()
    );
    let mut params = HashSet::new();
    for name in &list.params {
        assert_eq!(judge(name.as_bytes()), Ok(()), "{name}");
        assert!(params.insert(*name), "duplicate {name}");
    }
    let mut headers = HashSet::new();
    for name in &list.headers {
        assert_eq!(judge(name.as_bytes()), Ok(()), "{name}");
        assert!(fits_class(PointClass::Header, name.as_bytes()), "{name}");
        assert!(
            headers.insert(name.to_ascii_lowercase()),
            "duplicate {name}"
        );
    }
    // A full harvest of the list alone refuses nothing and keeps it all.
    let set = Harvest::new(ALL, Budget::default())
        .expect("classes")
        .finish();
    assert!(set.refused.is_empty(), "{:?}", set.refused);
    assert!(!set.capped);
    assert_eq!(set.of(PointClass::Header).count(), list.headers.len());
    assert_eq!(set.of(PointClass::Query).count(), list.params.len());
}

#[test]
fn the_testbed_hidden_inputs_are_candidates() {
    // crates/teapot-testbed/src/endpoints/app/hidden_params.rs: HIDDEN_QUERY,
    // HIDDEN_BODY, HIDDEN_HEADER and HIDDEN_COOKIE.
    let set = Harvest::new(ALL, Budget::default())
        .expect("classes")
        .finish();
    assert!(find(&set, PointClass::Query, "debug").is_some());
    assert!(find(&set, PointClass::Body, "admin").is_some());
    assert!(find(&set, PointClass::Header, "X-Debug").is_some());
    assert!(find(&set, PointClass::Cookie, "debug").is_some());
}

// --- provenance -----------------------------------------------------------

#[test]
fn each_candidate_records_every_source_that_named_it() {
    let set = run(
        &[PointClass::Query],
        Budget::default(),
        &[
            (Location::Query, "period"),
            (Location::Query, "debug"),
            (Location::Form, "shared_name"),
        ],
        &[(
            7,
            r#"fetch("/x?shared_name=1&only_script=2"); x = {debug: 1};"#,
        )],
    );
    let bundled_only = find(&set, PointClass::Query, "admin").expect("admin");
    assert_eq!(
        bundled_only.sources,
        Sources {
            bundled: true,
            observed: false,
            script: false
        }
    );
    assert_eq!(bundled_only.script_flow, None);
    let observed_only = find(&set, PointClass::Query, "period").expect("period");
    assert_eq!(
        observed_only.sources,
        Sources {
            bundled: false,
            observed: true,
            script: false
        }
    );
    let script_only = find(&set, PointClass::Query, "only_script").expect("only_script");
    assert_eq!(
        script_only.sources,
        Sources {
            bundled: false,
            observed: false,
            script: true
        }
    );
    assert_eq!(script_only.script_flow, Some(FlowId(7)));
    let all_three = find(&set, PointClass::Query, "debug").expect("debug");
    assert_eq!(
        all_three.sources,
        Sources {
            bundled: true,
            observed: true,
            script: true
        }
    );
    assert_eq!(all_three.script_flow, Some(FlowId(7)));
    let two = find(&set, PointClass::Query, "shared_name").expect("shared_name");
    assert!(two.sources.observed && two.sources.script && !two.sources.bundled);
    // The best source sorts first: bundled, then observed, then script.
    let rank = |name: &str| {
        set.of(PointClass::Query)
            .position(|c| c.name == name)
            .expect(name)
    };
    assert!(rank("admin") < rank("period"));
    assert!(rank("period") < rank("only_script"));
    let serialized = serde_json::to_value(script_only).expect("json");
    assert_eq!(serialized["sources"]["script"], true);
    assert_eq!(serialized["script_flow"], 7);
}

#[test]
fn json_paths_give_their_keys_and_paths_give_nothing() {
    let set = run(
        &[PointClass::Body],
        Budget::default(),
        &[
            (Location::Json, "$.profile.items[].quantity_left"),
            (Location::Path, "{id}@2"),
        ],
        &[],
    );
    for key in ["profile", "items", "quantity_left"] {
        assert!(find(&set, PointClass::Body, key).is_some(), "{key}");
    }
    assert_eq!(set.observed_read, 2);
    assert!(set.refused.is_empty(), "{:?}", set.refused);
}

#[test]
fn a_harvest_takes_only_the_hidden_input_classes() {
    assert_eq!(
        Harvest::new(&[], Budget::default()).err(),
        Some(HarvestError::NoClass)
    );
    for class in [PointClass::Path, PointClass::Ambient] {
        assert_eq!(
            Harvest::new(&[PointClass::Query, class], Budget::default()).err(),
            Some(HarvestError::Unsupported(class))
        );
    }
    let set = Harvest::new(&[PointClass::Cookie, PointClass::Cookie], Budget::default())
        .expect("cookie")
        .finish();
    assert_eq!(set.classes, vec![PointClass::Cookie]);
    assert!(set.candidates.iter().all(|c| c.class == PointClass::Cookie));
}

// --- determinism ----------------------------------------------------------

const SCRIPT_A: &str = r#"
    // a comment with "not_a_name_here" inside
    const cfg = {featureFlag: true, 'quoted_key': 2, "Other": 3};
    fetch(`/api/report?period=${p}&with_extra=1`);
    if (/["'&<>]/g.test(s)) { escape(s) }
"#;
const SCRIPT_B: &str = r#"
    api.get("/search?term=x&page_token_hint=2");
    var opts = {verboseLog: 1, nested: {deep_key: 2}};
    var t = `outer ${ {inner_key: 1}.inner_key } done?late_pair=1`;
"#;
const SCRIPT_C: &str = r#"x = {alpha_one: 1, beta_two: 2, gamma_three: "delta_four"};"#;

#[test]
fn the_same_project_gives_the_same_ordered_set_whatever_the_capture_order() {
    let observed = [
        (Location::Query, "zeta"),
        (Location::Cookie, "theme"),
        (Location::Header, "x-forwarded-for"),
        (Location::Form, "q"),
        (Location::Json, "$.user.role_name"),
    ];
    let first = run(
        ALL,
        Budget::default(),
        &observed,
        &[(1, SCRIPT_A), (2, SCRIPT_B), (3, SCRIPT_C)],
    );
    // The same run again: identical, flow IDs and all.
    let again = run(
        ALL,
        Budget::default(),
        &observed,
        &[(1, SCRIPT_A), (2, SCRIPT_B), (3, SCRIPT_C)],
    );
    assert_eq!(first, again);
    // Captured in another order: other flow IDs, the same ordered set.
    let mut reversed = observed;
    reversed.reverse();
    let other = run(
        ALL,
        Budget::default(),
        &reversed,
        &[(4, SCRIPT_C), (5, SCRIPT_B), (6, SCRIPT_A)],
    );
    assert_eq!(shape_of(&first), shape_of(&other));
    assert_eq!(first.refused, other.refused);
    for name in [
        "featureFlag",
        "quoted_key",
        "Other",
        "with_extra",
        "verboseLog",
        "deep_key",
        "inner_key",
        "late_pair",
        "page_token_hint",
        "delta_four",
    ] {
        assert!(find(&first, PointClass::Query, name).is_some(), "{name}");
    }
    // A comment, the regex's quotes and code outside a key are not names.
    assert!(find(&first, PointClass::Query, "not_a_name_here").is_none());
    assert!(find(&first, PointClass::Query, "escape").is_none());
    // Sorted: class, best source, name.
    let keys: Vec<_> = first
        .candidates
        .iter()
        .map(|c| {
            let compared = if c.class == PointClass::Header {
                c.name.to_ascii_lowercase()
            } else {
                c.name.clone()
            };
            (c.class, c.sources.best(), compared)
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

#[test]
fn past_the_caps_the_set_keeps_what_sorts_first_whatever_the_order() {
    let base = Harvest::new(&[PointClass::Query], Budget::default())
        .expect("query")
        .finish()
        .candidates
        .len();
    let budget = Budget {
        max_candidates: base + 3,
        ..Budget::default()
    };
    let scripts = [(1, SCRIPT_A), (2, SCRIPT_B), (3, SCRIPT_C)];
    let mut shapes = Vec::new();
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
        let ordered: Vec<(u64, &str)> = order.iter().map(|&i| scripts[i]).collect();
        let set = run(
            &[PointClass::Query],
            budget,
            &[(Location::Query, "zeta")],
            &ordered,
        );
        assert!(set.capped);
        assert_eq!(set.candidates.len(), base + 3);
        shapes.push(shape_of(&set));
    }
    assert!(shapes.windows(2).all(|w| w[0] == w[1]), "{shapes:#?}");
    // The observed name sorts before every script name, so it stays.
    assert!(shapes[0].iter().any(|(_, n, _)| n == "zeta"));

    // The byte cap the same way: bundled names only, the first that fit.
    let tight = Budget {
        max_candidate_bytes: 40,
        ..Budget::default()
    };
    let a = run(
        &[PointClass::Query],
        tight,
        &[],
        &[(1, SCRIPT_A), (2, SCRIPT_B)],
    );
    let b = run(
        &[PointClass::Query],
        tight,
        &[],
        &[(2, SCRIPT_B), (1, SCRIPT_A)],
    );
    assert!(a.capped && a.bytes <= 40);
    assert_eq!(shape_of(&a), shape_of(&b));
    let bytes: usize = a.candidates.iter().map(|c| c.name.len()).sum();
    assert_eq!(bytes, a.bytes);
}

#[test]
fn the_byte_cap_keeps_the_longest_prefix_that_fits_even_when_a_later_name_is_short() {
    // After the bundled names, 30 bytes are left. In key order the script
    // names are A (24 bytes), B (14) and C (3): A fits, A and B do not, so
    // the set ends at A. C must not take B's place in any order.
    let base = Harvest::new(&[PointClass::Query], Budget::default())
        .expect("query")
        .finish();
    let budget = Budget {
        max_candidate_bytes: base.bytes + 30,
        ..Budget::default()
    };
    let a = format!("aa1_{}", "a".repeat(20));
    let b = format!("aa2_{}", "b".repeat(10));
    let c = "zz9";
    let script = |name: &str| format!("x = {{{name}: 1}};");
    let (sa, sb, sc) = (script(&a), script(&b), script(c));
    for order in [
        [(1, sa.as_str()), (2, sb.as_str()), (3, sc.as_str())],
        [(3, sc.as_str()), (1, sa.as_str()), (2, sb.as_str())],
        [(2, sb.as_str()), (3, sc.as_str()), (1, sa.as_str())],
    ] {
        let set = run(&[PointClass::Query], budget, &[], &order);
        let scripted: Vec<&str> = set
            .of(PointClass::Query)
            .filter(|c| c.sources.script)
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(scripted, [a.as_str()], "{order:?}");
        assert!(set.capped);
        assert_eq!(set.bytes, base.bytes + 24);
    }
}

// --- scripts that are not read ---------------------------------------------

fn outcome(set: &CandidateSet, flow: u64) -> ScriptOutcome {
    set.scripts
        .iter()
        .find(|s| s.flow == FlowId(flow))
        .map(|s| s.outcome)
        .expect("listed")
}

fn reason(set: &CandidateSet, flow: u64) -> SkipReason {
    match outcome(set, flow) {
        ScriptOutcome::Skipped { reason, .. } => reason,
        ScriptOutcome::Read { names } => panic!("read, {names} names"),
    }
}

#[test]
fn binary_oversized_malformed_and_truncated_scripts_are_skipped_and_reported() {
    let budget = Budget {
        max_script_bytes: 4096,
        ..Budget::default()
    };
    let mut harvest = Harvest::new(&[PointClass::Query], budget)
        .expect("query")
        .scripts();
    let js = js_headers();
    let gz = Headers::from_iter([
        ("Content-Type", "text/javascript"),
        ("Content-Encoding", "gzip"),
    ]);
    let utf8 = Headers::from_iter([("Content-Type", "text/javascript; charset=utf-8")]);
    let sjis = Headers::from_iter([("Content-Type", "text/javascript; charset=shift_jis")]);
    let br = Headers::from_iter([("Content-Encoding", "compress")]);
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR binary_name_1".to_vec();
    let big = format!("x = {{{}: 1}};", "big_name_".repeat(600));
    let bomb = gzip(&vec![b' '; 64 * 1024]);
    let full = gzip(b"y = {gzip_name: 1};");
    let cut = full[..full.len() - 6].to_vec();
    let mut corrupt = full.clone();
    corrupt[12] ^= 0xff;
    corrupt[13] ^= 0xff;
    let cases: Vec<(u64, &Headers, Vec<u8>, bool)> = vec![
        (1, &js, png, true),
        (2, &js, b"a = 1; \0 b = {nul_name: 2};".to_vec(), true),
        (3, &js, big.into_bytes(), true),
        (4, &gz, bomb, true),
        (
            5,
            &js,
            br#"x = {fine: 1}; y = "never closed"#.to_vec(),
            true,
        ),
        (
            6,
            &js,
            b"/* never closed {key_in_comment: 1}".to_vec(),
            true,
        ),
        (7, &js, b"t = `never ${closed}".to_vec(), true),
        (8, &sjis, b"x = {other_charset: 1};".to_vec(), true),
        (9, &gz, corrupt, true),
        (10, &br, b"z = {coded_name: 1};".to_vec(), true),
        (11, &gz, cut, true),
        (12, &js, b"w = {capture_cut_name: 1};".to_vec(), false),
        (13, &gz, full, true),
        (14, &utf8, b"x = {bad_utf8: '\xff\xfe\xfd'};".to_vec(), true),
    ];
    for (flow, headers, body, complete) in &cases {
        harvest.script(Script {
            flow: FlowId(*flow),
            headers,
            body,
            capture_complete: *complete,
        });
    }
    let set = harvest.finish();
    assert_eq!(reason(&set, 1), SkipReason::Binary);
    assert_eq!(reason(&set, 2), SkipReason::Binary);
    assert_eq!(reason(&set, 3), SkipReason::Oversized);
    assert_eq!(reason(&set, 4), SkipReason::Oversized);
    for flow in [5, 6, 7, 8, 9, 10] {
        assert_eq!(reason(&set, flow), SkipReason::Malformed, "flow {flow}");
    }
    assert_eq!(reason(&set, 11), SkipReason::Truncated);
    assert_eq!(reason(&set, 12), SkipReason::Truncated);
    assert_eq!(outcome(&set, 13), ScriptOutcome::Read { names: 1 });
    // Bytes that are not UTF-8 under a UTF-8 label: the sniffer calls that
    // binary.
    assert_eq!(reason(&set, 14), SkipReason::Binary);
    // Nothing of a skipped script is a candidate, not even its first part.
    let query = names(&set, PointClass::Query);
    for name in [
        "binary_name_1",
        "nul_name",
        "fine",
        "key_in_comment",
        "other_charset",
        "bad_utf8",
        "coded_name",
        "capture_cut_name",
    ] {
        assert!(!query.iter().any(|n| n == name), "{name}");
    }
    assert!(query.iter().any(|n| n == "gzip_name"));
    // Listed in flow order, with a reason in words.
    let flows: Vec<u64> = set.scripts.iter().map(|s| s.flow.0).collect();
    assert_eq!(flows, (1..=14).collect::<Vec<_>>());
    let json = serde_json::to_value(set.scripts[4]).expect("json");
    assert_eq!(json["outcome"], "skipped");
    assert_eq!(json["reason"], "malformed");
    assert_eq!(json["detail"], "a string never ends");
    // The oversized body was never decoded past the cap.
    assert!(set.script_bytes <= 14 * 4096, "{}", set.script_bytes);
}

#[test]
fn the_script_budget_is_charged_as_scripts_are_read() {
    let budget = Budget {
        max_scripts: 3,
        max_script_bytes: 64,
        max_script_total: 80,
        ..Budget::default()
    };
    let set = run(
        &[PointClass::Query],
        budget,
        &[],
        &[
            (1, "a = {first_name_x: 1};"),
            (2, "b = {second_name_x: 1, more_padding_here: 2};"),
            (3, "c = {third_name_x: 1};"),
            (4, "d = {fourth_name_x: 1};"),
            (5, "e = {fifth_name_x: 1};"),
        ],
    );
    assert_eq!(outcome(&set, 1), ScriptOutcome::Read { names: 1 });
    // 22 bytes charged; the second needs 45 of the 58 left: read.
    assert_eq!(outcome(&set, 2), ScriptOutcome::Read { names: 2 });
    // 67 charged, 13 left: the third is cut by the total, not by its size.
    assert_eq!(reason(&set, 3), SkipReason::Budget);
    assert_eq!(set.scripts.len(), 3);
    assert_eq!(set.scripts_unlisted, 2);
    assert_eq!(set.script_bytes, 80);
    assert!(find(&set, PointClass::Query, "third_name_x").is_none());
    assert!(find(&set, PointClass::Query, "fifth_name_x").is_none());
}

#[test]
fn the_inventory_read_is_capped() {
    let budget = Budget {
        max_observed: 2,
        ..Budget::default()
    };
    let set = run(
        &[PointClass::Query],
        budget,
        &[
            (Location::Query, "obs_one"),
            (Location::Query, "obs_two"),
            (Location::Query, "obs_three"),
        ],
        &[],
    );
    assert_eq!(set.observed_read, 2);
    assert!(set.observed_cut);
    assert!(find(&set, PointClass::Query, "obs_three").is_none());
}

#[test]
fn a_large_script_is_one_linear_pass() {
    // 1 MiB of distinct keys and query pairs: one pass, hash de-duplication.
    let mut text = String::from("x = {");
    let mut i = 0u32;
    while text.len() < 1024 * 1024 {
        write!(text, "key_{i}: \"/p?pair_{i}=1\", ").expect("string");
        i += 1;
    }
    text.push_str("};");
    let budget = Budget {
        max_candidates: 1_000_000,
        max_candidate_bytes: 64 * 1024 * 1024,
        ..Budget::default()
    };
    let set = run(&[PointClass::Query], budget, &[], &[(1, &text)]);
    let ScriptOutcome::Read { names } = outcome(&set, 1) else {
        panic!("skipped");
    };
    assert_eq!(names, 2 * i as usize);
}

// --- confusable names -------------------------------------------------------

#[test]
fn confusable_query_and_body_names_follow_the_one_rule() {
    let cyrillic = "d\u{0435}bug"; // Cyrillic small ie
    let fullwidth = "\u{ff44}ebug"; // fullwidth d
    let set = run(
        &[PointClass::Query, PointClass::Body],
        Budget::default(),
        &[
            (Location::Query, "Debug"),
            (Location::Query, "user-id"),
            (Location::Query, "user_id"),
            (Location::Query, cyrillic),
            (Location::Form, fullwidth),
            (Location::Query, "de%62ug"),
            (Location::Query, "with space"),
            (Location::Multipart, "a/b"),
            (Location::Form, "-leading"),
            (Location::Json, "$.Admin"),
            (Location::Query, "items[]"),
            (Location::Query, ""),
            (Location::Query, &"n".repeat(MAX_NAME + 1)),
        ],
        &[(
            9,
            &format!("x = {{\"{cyrillic}\": 1, \"de%62ug\": 2, ok_name: 3}};"),
        )],
    );
    for class in [PointClass::Query, PointClass::Body] {
        let got = names(&set, class);
        // Case and `_` against `-` make different names.
        for name in [
            "debug", "Debug", "user_id", "user-id", "admin", "Admin", "items[]", "ok_name",
        ] {
            assert_eq!(
                got.iter().filter(|n| *n == name).count(),
                1,
                "{class} {name}"
            );
        }
        // Lookalikes and encodings are refused, never mapped to `debug`.
        for name in [
            cyrillic,
            fullwidth,
            "de%62ug",
            "with space",
            "a/b",
            "-leading",
        ] {
            assert!(!got.iter().any(|n| n == name), "{class} {name}");
        }
    }
    let debug = find(&set, PointClass::Query, "debug").expect("debug");
    assert!(!debug.sources.observed && !debug.sources.script);
    assert_eq!(refused(&set, Source::Observed, Refusal::NotAscii), 2);
    assert_eq!(refused(&set, Source::Observed, Refusal::Percent), 1);
    assert_eq!(refused(&set, Source::Observed, Refusal::Character), 3);
    assert_eq!(refused(&set, Source::Observed, Refusal::Empty), 1);
    assert_eq!(refused(&set, Source::Observed, Refusal::TooLong), 1);
    assert_eq!(refused(&set, Source::Script, Refusal::NotAscii), 1);
    assert_eq!(refused(&set, Source::Script, Refusal::Percent), 1);
}

#[test]
fn confusable_header_names_fold_case_only() {
    let set = run(
        &[PointClass::Header],
        Budget::default(),
        &[
            (Location::Header, "x-debug"),
            (Location::Header, "x-forwarded-host"),
            (Location::Header, "x_debug"),
            (Location::Header, "x-d\u{0435}bug"),
            (Location::Header, "x-debug[]"),
        ],
        &[(
            3,
            r#"h = {"X-DEBUG": 1, "x-Script-Only": 2, "X-script-only": 3};"#,
        )],
    );
    let got = names(&set, PointClass::Header);
    // One `X-Debug`, in the bundled spelling, from all three sources.
    assert_eq!(
        got.iter()
            .filter(|n| n.eq_ignore_ascii_case("x-debug"))
            .count(),
        1,
        "{got:?}"
    );
    let debug = find(&set, PointClass::Header, "X-Debug").expect("X-Debug");
    assert!(debug.sources.bundled && debug.sources.observed && debug.sources.script);
    assert!(find(&set, PointClass::Header, "X-Forwarded-Host").is_some());
    // `_` is not `-`.
    assert!(find(&set, PointClass::Header, "x_debug").is_some());
    // A script-only header: the spelling that sorts first.
    assert!(
        find(&set, PointClass::Header, "X-script-only").is_some(),
        "{got:?}"
    );
    assert!(find(&set, PointClass::Header, "x-Script-Only").is_none());
    // A lookalike is refused; brackets are not a header name.
    assert!(
        !got.iter().any(|n| n.contains('[') || !n.is_ascii()),
        "{got:?}"
    );
    assert_eq!(refused(&set, Source::Observed, Refusal::NotAscii), 1);
}

#[test]
fn confusable_cookie_names() {
    let set = run(
        &[PointClass::Cookie],
        Budget::default(),
        &[
            (Location::Cookie, "theme"),
            (Location::Cookie, "Theme"),
            (Location::Cookie, "debug"),
            (Location::Cookie, "pref[]"),
            (Location::Cookie, "th\u{0435}me"),
            (Location::Cookie, "the%6De"),
        ],
        &[],
    );
    let got = names(&set, PointClass::Cookie);
    assert_eq!(got.iter().filter(|n| *n == "theme").count(), 1);
    assert_eq!(got.iter().filter(|n| *n == "Theme").count(), 1);
    let debug = find(&set, PointClass::Cookie, "debug").expect("debug");
    assert!(debug.sources.bundled && debug.sources.observed);
    assert!(
        !got.iter()
            .any(|n| n.contains('[') || n.contains('%') || !n.is_ascii())
    );
    assert_eq!(refused(&set, Source::Observed, Refusal::NotAscii), 1);
    assert_eq!(refused(&set, Source::Observed, Refusal::Percent), 1);
}

// --- secrets ----------------------------------------------------------------

#[test]
fn a_secret_looking_identifier_is_never_a_candidate_nor_printed() {
    // Built at run time, so no scanner takes the test for a leak.
    let github = format!("gh{}_{}", "p", "Ab3".repeat(12));
    let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPL0");
    let stripe = format!("sk_{}_{}", "live", "9x".repeat(10));
    let text = format!(
        "const k = \"{github}\"; x = {{{aws}: 1, plain_name: 2}}; fetch(\"/a?{stripe}=1\");"
    );
    let set = run(
        &[PointClass::Query, PointClass::Body, PointClass::Cookie],
        Budget::default(),
        &[(Location::Query, &aws)],
        &[(1, &text)],
    );
    for secret in [&github, &aws, &stripe] {
        assert!(!set.candidates.iter().any(|c| c.name == *secret));
        let json = serde_json::to_string(&set).expect("json");
        assert!(!json.contains(secret.as_str()), "{json}");
        assert!(!format!("{set:?}").contains(secret.as_str()));
    }
    assert_eq!(refused(&set, Source::Script, Refusal::Secret), 3);
    assert_eq!(refused(&set, Source::Observed, Refusal::Secret), 1);
    assert_eq!(outcome(&set, 1), ScriptOutcome::Read { names: 1 });
    assert!(find(&set, PointClass::Query, "plain_name").is_some());
    // A sensitive name is a name, not a secret.
    assert_eq!(judge(b"api_key"), Ok(()));
    assert_eq!(judge(github.as_bytes()), Err(Refusal::Secret));
}

// --- the lexer ----------------------------------------------------------------

fn lexed(text: &str) -> Result<Vec<(Pool, String)>, &'static str> {
    let mut out = Vec::new();
    script::names(text, &mut |pool, name| {
        out.push((pool, String::from_utf8_lossy(name).into_owned()));
    })?;
    Ok(out)
}

#[test]
fn the_lexer_tells_code_from_text() {
    let got = lexed(
        r#"
        a = b / c / d; // division, then "not_this"
        r = /it's "quoted" [/]/gi; s = {re_key: /x/};
        u = `start ${ {tpl_key: `inner?nested_pair=1`} } end?after_pair=1`;
        v = "line \
        continued"; w = 'X-Custom-Header'; t = typeof q === "object";
        case_label: for (;;) {}
        "#,
    )
    .expect("whole");
    let names: Vec<&str> = got.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "re_key",
            "tpl_key",
            "nested_pair",
            "after_pair",
            "X-Custom-Header"
        ],
        "{got:?}"
    );
    assert_eq!(got[4].0, Pool::Header);
    assert_eq!(got[0].0, Pool::Param);
}

#[test]
fn the_lexer_refuses_what_never_ends() {
    for text in [
        "x = 'open",
        "x = \"line\nbreak\"",
        "/* open",
        "x = `open",
        "x = `a ${ b",
        "x = (/open",
        "x = (/a\nb/)",
    ] {
        assert!(lexed(text).is_err(), "{text:?}");
    }
    let deep = format!("x = {}", "`${".repeat(script::MAX_TEMPLATE_NESTING + 1));
    assert_eq!(lexed(&deep), Err("templates are nested too deep"));
    let long = format!("x = (/{}/)", "a".repeat(5000));
    assert_eq!(lexed(&long), Err("a regular expression is too long"));
}

// --- review cr-zcsjr9 -------------------------------------------------------

fn one_script(budget: Budget, headers: &Headers, body: &[u8]) -> CandidateSet {
    let mut harvest = Harvest::new(&[PointClass::Query], budget)
        .expect("query")
        .scripts();
    harvest.script(Script {
        flow: FlowId(1),
        headers,
        body,
        capture_complete: true,
    });
    harvest.finish()
}

#[test]
fn charset_conversion_is_charged_against_the_script_caps() {
    // th-1cj5c0: each 0x80 is one windows-1252 byte and three of UTF-8, so
    // these 6 bytes are 10 bytes of text, over a 6-byte cap.
    let w1252 = Headers::from_iter([("Content-Type", "text/javascript; charset=windows-1252")]);
    let six = Budget {
        max_script_bytes: 6,
        max_script_total: 6,
        ..Budget::default()
    };
    let set = one_script(six, &w1252, b"'\x80''\x80'");
    assert_eq!(reason(&set, 1), SkipReason::Oversized);
    assert!(set.script_bytes <= 6, "{}", set.script_bytes);

    // Text exactly at the cap is read: `'€'` is 5 bytes of UTF-8.
    let five = Budget {
        max_script_bytes: 5,
        max_script_total: 5,
        ..Budget::default()
    };
    let set = one_script(five, &w1252, b"'\x80'");
    assert_eq!(outcome(&set, 1), ScriptOutcome::Read { names: 0 });
    assert_eq!(set.script_bytes, 5);

    // The total is charged with the text: 5 of 8 used, the next 5 is over.
    let total = Budget {
        max_script_bytes: 100,
        max_script_total: 8,
        ..Budget::default()
    };
    let mut harvest = Harvest::new(&[PointClass::Query], total)
        .expect("query")
        .scripts();
    for flow in [1, 2] {
        harvest.script(Script {
            flow: FlowId(flow),
            headers: &w1252,
            body: b"'\x80'",
            capture_complete: true,
        });
    }
    let set = harvest.finish();
    assert_eq!(outcome(&set, 1), ScriptOutcome::Read { names: 0 });
    assert_eq!(reason(&set, 2), SkipReason::Budget);
    // The second conversion stopped after `'`: 3 bytes left, and `€` is 3
    // more. What it produced is charged, never more than the total.
    assert_eq!(set.script_bytes, 6);

    // UTF-16 with a byte order mark: twice the bytes before conversion, and
    // exactly the allowance after it, is read; one byte less is not.
    let script = "x = {utf_sixteen: 1};";
    let mut body = vec![0xFF, 0xFE];
    for unit in script.encode_utf16() {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    let plain = Headers::from_iter([("Content-Type", "text/javascript")]);
    let exact = Budget {
        max_script_bytes: 1000,
        max_script_total: script.len(),
        ..Budget::default()
    };
    let set = one_script(exact, &plain, &body);
    assert_eq!(outcome(&set, 1), ScriptOutcome::Read { names: 1 });
    assert_eq!(set.script_bytes, script.len());
    let short = Budget {
        max_script_total: script.len() - 1,
        ..exact
    };
    assert_eq!(
        reason(&one_script(short, &plain, &body), 1),
        SkipReason::Budget
    );
}

#[test]
fn script_names_go_straight_into_the_bounded_set() {
    // th-223jff: 500 000 distinct keys, more than 8 MiB would allow no
    // more; the set never holds more than the cap plus the name offered.
    let mut text = String::from("x={");
    for i in 0..500_000 {
        write!(text, "a{i:06}:0,").expect("string");
    }
    text.push_str("};");
    let headers = js_headers();
    for max_candidates in [10_000, 0] {
        let budget = Budget {
            max_candidates,
            ..Budget::default()
        };
        let mut harvest = Harvest::new(&[PointClass::Query], budget)
            .expect("query")
            .scripts();
        harvest.script(Script {
            flow: FlowId(1),
            headers: &headers,
            body: text.as_bytes(),
            capture_complete: true,
        });
        assert!(
            harvest.inner.set.peak <= max_candidates + 1,
            "peak {}",
            harvest.inner.set.peak
        );
        let set = harvest.finish();
        assert_eq!(outcome(&set, 1), ScriptOutcome::Read { names: 500_000 });
        assert!(set.capped);
        assert!(set.candidates.len() <= max_candidates);
        if max_candidates == 0 {
            assert_eq!(set.candidates, Vec::new());
        } else {
            // The bundled names sort first; the script's smallest follow.
            let scripted: Vec<&str> = set
                .candidates
                .iter()
                .filter(|c| c.sources.script)
                .map(|c| c.name.as_str())
                .collect();
            assert_ne!(scripted, Vec::<&str>::new());
            assert!(scripted.windows(2).all(|w| w[0] < w[1]));
            assert_eq!(scripted[0], "a000000");
        }
    }
}

#[test]
fn json_inventory_paths_are_parsed_and_give_only_keys() {
    // th-8olhfs.
    let set = run(
        &[PointClass::Body],
        Budget::default(),
        &[
            (Location::Json, "$.items[0].qty"),
            (Location::Json, "$.profile[\"a.b\"]"),
            (Location::Json, "$.list[][].leaf_key"),
            (Location::Json, "$[\"x[]y\"]"),
            (Location::Json, "$.a..b"),
        ],
        &[],
    );
    let got = names(&set, PointClass::Body);
    for name in ["items", "qty", "profile", "a.b", "list", "leaf_key", "x[]y"] {
        assert!(got.iter().any(|n| n == name), "{name}: {got:?}");
    }
    for name in ["0", "a", "b", "x[0]y"] {
        assert!(
            !set.candidates
                .iter()
                .any(|c| c.name == name && !c.sources.bundled),
            "{name}"
        );
    }
    assert_eq!(refused(&set, Source::Observed, Refusal::Path), 1);
}

#[test]
fn dotted_names_in_scripts_reach_the_rule() {
    // th-18581n.
    let set = run(
        &[PointClass::Query],
        Budget::default(),
        &[],
        &[(1, r#"a = "/p?user.id=1"; b = "account.number";"#)],
    );
    for name in ["user.id", "account.number"] {
        let candidate = find(&set, PointClass::Query, name).expect(name);
        assert!(candidate.sources.script);
    }
}

#[test]
fn an_explicit_query_pair_is_a_parameter_whatever_its_spelling() {
    // th-1t5rtx.
    let text = r#"fetch("/p?x-debug-mode=1"); h = {"x-from-literal": 1, x-no: 2};
        k = {"X-Key-Header": 1};"#;
    let query = run(&[PointClass::Query], Budget::default(), &[], &[(1, text)]);
    assert!(find(&query, PointClass::Query, "x-debug-mode").is_some());
    assert!(find(&query, PointClass::Query, "x-from-literal").is_none());
    let header = run(&[PointClass::Header], Budget::default(), &[], &[(1, text)]);
    assert!(find(&header, PointClass::Header, "x-debug-mode").is_none());
    assert!(find(&header, PointClass::Header, "x-from-literal").is_some());
    assert!(find(&header, PointClass::Header, "X-Key-Header").is_some());
}

// --- review cr-zcsjr9 round 2 ------------------------------------------------

#[test]
fn a_case_folded_alias_is_judged_on_its_own_spelling() {
    // th-3dcs6p: headers compare without case, the AWS key format does not.
    // The lower-case spelling is no secret; the upper-case one is, in
    // whichever order they come, for headers and cookies, observed or in a
    // script.
    let tail = "ABCDEFGHIJKLMNOP";
    let plain = format!("{}{tail}", "akia");
    let secret = format!("{}{tail}", "AKIA");
    assert_eq!(judge(plain.as_bytes()), Ok(()));
    assert_eq!(judge(secret.as_bytes()), Err(Refusal::Secret));
    let leaks = |set: &CandidateSet, secret: &str| {
        set.candidates.iter().any(|c| c.name.contains(secret))
            || serde_json::to_string(set).expect("json").contains(secret)
            || format!("{set:?}").contains(secret)
    };
    for (location, class) in [
        (Location::Header, PointClass::Header),
        (Location::Cookie, PointClass::Cookie),
    ] {
        for order in [[&plain, &secret], [&secret, &plain]] {
            let set = run(
                &[class],
                Budget::default(),
                &[(location, order[0]), (location, order[1])],
                &[],
            );
            assert!(!leaks(&set, &secret), "{class} {order:?}");
            assert_eq!(refused(&set, Source::Observed, Refusal::Secret), 1);
            let kept = set
                .of(class)
                .find(|c| c.name.eq_ignore_ascii_case(&plain))
                .expect("the plain spelling");
            assert_eq!(kept.name, plain, "{class} {order:?}");
        }
    }
    // In a script: `x-` literals for the header, bare literals for the
    // cookie; the plain spelling observed first, so a refused alias must not
    // add script provenance either.
    for (pool_prefix, location, class) in [
        ("x-", Location::Header, PointClass::Header),
        ("", Location::Cookie, PointClass::Cookie),
    ] {
        let plain = format!("{pool_prefix}{plain}");
        let secret = format!("{pool_prefix}{secret}");
        for text in [
            format!("a = \"{plain}\"; b = \"{secret}\";"),
            format!("a = \"{secret}\"; b = \"{plain}\";"),
        ] {
            let set = run(&[class], Budget::default(), &[], &[(1, &text)]);
            assert!(!leaks(&set, &secret), "{class} {text}");
            assert_eq!(refused(&set, Source::Script, Refusal::Secret), 1);
            assert!(find(&set, class, &plain).is_some(), "{class} {text}");
        }
        let only_alias = format!("b = \"{secret}\";");
        let set = run(
            &[class],
            Budget::default(),
            &[(location, &plain)],
            &[(1, &only_alias)],
        );
        assert!(!leaks(&set, &secret));
        let kept = find(&set, class, &plain).expect("observed");
        assert!(kept.sources.observed && !kept.sources.script, "{class}");
        assert_eq!(kept.script_flow, None);
    }
}
