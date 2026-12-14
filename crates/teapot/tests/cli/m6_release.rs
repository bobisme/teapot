//! bn-gw5m: Release feature reporting; bn-1qmz adds packaging checks after this.

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout, teapot};

#[test]
fn version_json_reports_build_metadata() {
    let out = teapot(&["version", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let mut value: Value = serde_json::from_str(&stdout(&out)).expect("version JSON");
    let info = &mut value["version"];
    assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(info["os"], std::env::consts::OS);
    assert_eq!(info["arch"], std::env::consts::ARCH);
    let target = info["target"].as_str().expect("Cargo target");
    assert!(
        target.starts_with(&format!("{}-", std::env::consts::ARCH)),
        "{target}"
    );
    assert_eq!(
        info["profile"],
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    assert_eq!(info["commit"], json!(option_env!("TEAPOT_GIT_COMMIT")));
    assert_eq!(
        info["features"]["impersonate"],
        cfg!(feature = "impersonate")
    );
    assert_eq!(
        info["public_suffix_list_date"],
        teapot_core::names::public_suffix::snapshot_date().expect("bundled list date")
    );
    // bn-39uj: the bundled hidden-parameter word list, as its header says.
    let list = teapot_core::param_candidates::WORD_LIST;
    assert_eq!(
        info["param_word_list"],
        json!({
            "name": list.name,
            "version": list.version,
            "date": list.date,
            "license": list.license,
            "count": teapot_core::param_candidates::bundled().len(),
        })
    );

    for key in ["version", "os", "arch", "target", "profile", "commit"] {
        info[key] = json!(format!("<{key}>"));
    }
    info["features"]["impersonate"] = json!("<feature flag>");
    insta::assert_json_snapshot!("version-json", value);
}
