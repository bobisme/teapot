//! bn-sp8v: Race command protocol selection and its output contract.

use teapot_api::commands::flows_race::FlowsRace;
use teapot_api::registry::{ArgKind, CommandInfo, ValueType};

use crate::m6_surface::Surface;

// M5 owns the base command. This row covers its M6 protocol extension.
pub const SURFACE: Surface = Surface {
    bone: "bn-sp8v",
    commands: &["flows.race"],
    ..Surface::EMPTY
};

#[test]
fn flows_race_exposes_http2_and_the_release_write_result() {
    let info = CommandInfo::of::<FlowsRace>().expect("flows.race declaration");
    let http2 = info.arg("http2").expect("--http2");
    assert_eq!(http2.long, "http2");
    assert_eq!(http2.kind, ArgKind::Switch);
    assert_eq!(http2.value, ValueType::Boolean);

    let result = info.schema().result.to_string();
    assert!(result.contains("protocol"), "{result}");
    assert!(result.contains("http2-single-packet"), "{result}");
    assert!(result.contains("final_frames_in_one_write"), "{result}");
}
