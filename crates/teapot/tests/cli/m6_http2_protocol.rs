//! bn-2ytv: recorded protocol through the process CLI and an offline HAR.

use std::path::Path;

use serde_json::Value;
use teapot_core::flow::{Flow, FlowHttpVersion, HttpVersion, Provenance};

use crate::exit_codes::{code, stderr, stdout, teapot};
use crate::flows::{flow, spec, store_flows};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};

pub const SURFACE: Surface = Surface {
    bone: "bn-2ytv",
    commands: &["flows.list", "flows.show"],
    real_output: check_existing_http1,
    ..Surface::EMPTY
};

fn check_existing_http1(case: &mut Case<'_>) {
    let listed = case(&["flows", "list", "proto:h1"], &[0]);
    let rows = listed["flows"].as_array().expect("HTTP/1 rows");
    assert!(rows.iter().any(|row| row["id"] == 1));
    assert!(rows.iter().all(|row| row["proto"] == "h1"));
    let shown = case(&["flows", "show", "1"], &[0]);
    assert_eq!(shown["flow"]["http_version"], "HTTP/1.1");
}

fn run(root: &Path, args: &[&str]) -> String {
    let root_text = root.to_str().expect("project path");
    let words: Vec<_> = ["--project", root_text]
        .into_iter()
        .chain(args.iter().copied())
        .collect();
    let out = teapot(&words);
    assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
    crate::test_support::normalize_temp_path(&stdout(&out), root, "<project>")
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value)
        .expect("JSON")
        .replace('\u{202e}', "\\u202e")
}

fn h2_flow(path: &str) -> Flow {
    let mut flow = flow(spec(path));
    flow.provenance = Provenance::Relayed;
    flow.http_version = Some(FlowHttpVersion::Http2);
    flow.h2_stream = Some(7);
    let version = HttpVersion::from_bytes(b"HTTP/2");
    flow.request.line.as_mut().expect("request line").version = version.clone();
    flow.response
        .as_mut()
        .expect("response")
        .line
        .as_mut()
        .expect("status line")
        .version = version;
    flow
}

fn assert_inert(text: &str) {
    assert!(
        !text.chars().any(|c| {
            (c.is_control() && c != '\n')
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        }),
        "{text:?}"
    );
}

#[test]
fn list_and_show_report_h2_with_hostile_capture_data() {
    const PATH: &str = "/stream/\u{1b}[2J\u{202e}id";
    let (_tmp, root) = store_flows(&[h2_flow(PATH), flow(spec("/legacy"))]);
    let list = ["flows", "list", "proto:h2"];
    let text = run(&root, &[&list[..], &["--fields", "id,proto,path"]].concat());
    assert_inert(&text);
    assert!(text.contains("h2"));
    assert!(text.contains("\\x1b[2J"), "{text}");
    insta::assert_snapshot!("list-text", text);

    let list_json = json(&run(&root, &[&list[..], &["--json"]].concat()));
    let rows = list_json["flows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], 1);
    assert_eq!(rows[0]["proto"], "h2");
    assert_eq!(rows[0]["path"], PATH);
    insta::assert_snapshot!("list-json", pretty_json(&list_json));

    let show = ["flows", "show", "1", "--part", "headers"];
    let text = run(&root, &show);
    assert_inert(&text);
    assert!(
        text.lines()
            .any(|line| line.split_whitespace().eq(["http_version", "HTTP/2"]))
    );
    assert!(
        text.lines()
            .any(|line| line.split_whitespace().eq(["h2_stream", "7"]))
    );
    insta::assert_snapshot!("show-text", text);

    let show_json = json(&run(&root, &[&show[..], &["--json"]].concat()));
    assert_eq!(show_json["flow"]["http_version"], "HTTP/2");
    assert_eq!(show_json["flow"]["h2_stream"], 7);
    insta::assert_snapshot!("show-json", pretty_json(&show_json));

    for (verb, value) in [("list", list_json), ("show", show_json)] {
        let schema = json(&run(&root, &["schema", "flows", verb, "--json"]));
        let errors = check(&schema["schema"]["result"], &value);
        assert!(errors.is_empty(), "{verb}: {errors:?}");
    }
}

#[test]
fn an_h2_har_keeps_its_version_after_import_through_the_cli() {
    let (tmp, root) = store_flows(&[h2_flow("/stream")]);
    let archive = tmp.path().join("flow.har");
    let name = archive.to_str().expect("HAR path");
    run(
        &root,
        &["flows", "export", "1", "--as", "har", "--output", name],
    );
    let har = json(&std::fs::read_to_string(&archive).expect("HAR"));
    let entry = &har["log"]["entries"][0];
    assert_eq!(entry["request"]["httpVersion"], "HTTP/2");
    assert_eq!(entry["response"]["httpVersion"], "HTTP/2");

    run(&root, &["flows", "import", name]);
    let imported = json(&run(
        &root,
        &["flows", "show", "2", "--part", "headers", "--json"],
    ));
    assert_eq!(imported["flow"]["origin"], "import");
    assert_eq!(imported["flow"]["http_version"], "HTTP/2");
    assert!(imported["flow"].get("h2_stream").is_none());
    let listed = json(&run(&root, &["flows", "list", "proto:h2", "--json"]));
    let ids: Vec<_> = listed["flows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|row| row["id"].as_u64())
        .collect();
    assert_eq!(ids, [2, 1]);
}
