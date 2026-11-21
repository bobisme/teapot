//! Listener modes in the engine.
//!
//! Plan 3.1, 6.3: the parsed
//! `teapot_core::mode::Mode` from `--mode` or `proxy.mode`, carried into the
//! connection context (`EngineCtx::mode`), shown in `proxy status`, `proxy
//! start` and `doctor`. Regular mode is today's behaviour: nothing about a
//! regular listener reads the mode.
//!
//! This module only selects the mode and carries it. A mode whose behaviour
//! belongs to another bone is refused at start-up by [`require_built`], the
//! one seam those bones replace: bn-arg6 turns the `Reverse` arm into
//! `Ok(())` when its listener branch is built, bn-24i0 does the same for
//! `Upstream`. Until then the engine does not start in that mode, so no
//! listener ever runs in a mode that is not served.
//!
//! Owner: bn-ouw4. `reverse.rs` is bn-arg6's; upstream mode's dial is
//! `crate::upstream::proxy` (bn-24i0). M4, notes/m4-layout.md.

use teapot_core::mode::Mode;

pub mod reverse;

/// A mode that is valid but has no behaviour yet. The text says what to do
/// instead and names nothing inside teapot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{mode} mode is not available yet; use --mode regular, or leave --mode and [proxy] mode unset"
)]
pub struct ModeNotBuilt {
    /// The mode's word: `reverse` or `upstream`.
    pub mode: &'static str,
}

/// Whether the engine can serve `mode`. THE SEAM: each mode bone changes its
/// own arm from the refusal to `Ok(())` in the same change that builds the
/// behaviour, and nothing else here moves.
///
/// # Errors
///
/// [`ModeNotBuilt`] for a mode whose behaviour is not built.
pub const fn require_built(mode: &Mode) -> Result<(), ModeNotBuilt> {
    match mode {
        // bn-arg6: reverse mode (`reverse`) is served.
        Mode::Regular | Mode::Reverse { .. } => Ok(()),
        // bn-24i0: upstream proxy mode. Replace this arm with `Ok(())`.
        Mode::Upstream { .. } => Err(ModeNotBuilt { mode: "upstream" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_is_served_and_the_others_are_refused_in_plain_words() {
        assert_eq!(require_built(&Mode::Regular), Ok(()));
        // bn-arg6: reverse mode is served.
        let reverse: Mode = "reverse:https://target".parse().expect("mode");
        assert_eq!(require_built(&reverse), Ok(()));
        let text = "upstream:http://corp:3128";
        let mode: Mode = text.parse().expect("mode");
        let message = require_built(&mode).expect_err(text).to_string();
        assert!(message.contains("not available yet"), "{message}");
        assert!(message.contains(mode.word()), "{message}");
        assert!(!message.contains("bn-"), "{message}");
    }
}
