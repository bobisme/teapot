//! Memory of harvesting names from a hostile script (bn-39uj, review
//! th-223jff).
//!
//! A script with 500 000 distinct object keys, under the default caps
//! (10 000 candidates). The heap is counted by dhat's global allocator
//! (this test binary only): the most bytes live at once while the script is
//! read, past what was live before, is the copies of the text (the decoded
//! body and its UTF-8 text) and the capped set. Nothing grows with the number
//! of distinct names past the cap.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::fmt::Write as _;

use teapot_core::flow::{FlowId, Headers};
use teapot_core::param_candidates::{Budget, Harvest, Script, ScriptOutcome};
use teapot_core::points::PointClass;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const MIB: usize = 1024 * 1024;

#[test]
fn distinct_script_names_past_the_cap_take_no_memory() {
    let mut text = String::from("x={");
    for i in 0..500_000 {
        write!(text, "a{i:06}:0,").unwrap();
    }
    text.push_str("};");
    let headers: Headers =
        std::iter::once((b"content-type".as_slice(), b"text/javascript".as_slice())).collect();
    let mut harvest = Harvest::new(&[PointClass::Query], Budget::default())
        .unwrap()
        .scripts();

    let profiler = dhat::Profiler::builder()
        .testing()
        .trim_backtraces(Some(1))
        .build();
    let before = dhat::HeapStats::get().curr_bytes;
    harvest.script(Script {
        flow: FlowId(1),
        headers: &headers,
        body: text.as_bytes(),
        capture_complete: true,
    });
    let peak = dhat::HeapStats::get().max_bytes.saturating_sub(before);
    drop(profiler);

    let set = harvest.finish();
    assert_eq!(
        set.scripts[0].outcome,
        ScriptOutcome::Read { names: 500_000 }
    );
    assert_eq!(set.candidates.len(), Budget::default().max_candidates);
    // Two copies of the text, and the capped set with room to spare.
    let bound = 2 * text.len() + 4 * MIB;
    println!(
        "MEMORY script of {} bytes: peak {peak} bytes, bound {bound}",
        text.len()
    );
    assert!(peak <= bound, "peak {peak} > {bound}");
}
