//! bn-2v9p: the full sizes of the sampled redaction tests run in `just soak`.
//!
//! `just check` reads a sample of the generated case sets and 2 MiB bodies;
//! `TEAPOT_FULL_TESTS=1` reads everything. Only the soak recipe (CI's "soak"
//! job) sets it. These tests fail when the recipe stops setting it or stops
//! naming the five tests, so the full sizes cannot drop out unseen.

use std::fs;
use std::path::Path;

fn recipe() -> String {
    let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../justfile"))
        .expect("read justfile");
    let start = text.find("\nsoak runs=").expect("a soak recipe");
    let rest = &text[start + 1..];
    let end = rest.find("\n# ").unwrap_or(rest.len());
    rest[..end].to_owned()
}

#[test]
fn the_soak_recipe_runs_the_full_sized_redaction_tests() {
    let soak = recipe();
    assert!(
        soak.contains("TEAPOT_FULL_TESTS=1"),
        "soak does not set TEAPOT_FULL_TESTS=1:\n{soak}"
    );
    for named in [
        "binary(redact_memory)",
        "test(=tests::a_clap_error_masks_every_field_by_its_kind)",
        "test(=tests::a_clap_error_withholds_every_container_value)",
        "test(=tests::a_clap_error_withholds_every_part_of_a_value)",
    ] {
        assert!(soak.contains(named), "soak does not name {named}:\n{soak}");
    }
}

#[test]
fn the_soak_job_calls_the_soak_recipe_and_no_job_sets_the_variable_elsewhere() {
    let ci = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml"),
    )
    .expect("read ci.yml");
    assert!(ci.contains("just soak 5 tests.tar.zst"), "CI's soak job");
    assert!(
        !ci.contains("TEAPOT_FULL_TESTS"),
        "set in the recipe, one place"
    );
}
