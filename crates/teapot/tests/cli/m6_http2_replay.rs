//! bn-hty8: Protocol selectors and replay dry-run output.

use crate::m6_surface::Surface;

pub const SURFACE: Surface = Surface {
    bone: "bn-hty8",
    commands: &["flows.replay", "requests.send"],
    not_run: &[
        (
            "flows.replay",
            "protocol dry runs and typed refusals need a running engine (replay.rs)",
        ),
        (
            "requests.send",
            "protocol dry runs and typed refusals need a running engine (requests.rs)",
        ),
    ],
    ..Surface::EMPTY
};
