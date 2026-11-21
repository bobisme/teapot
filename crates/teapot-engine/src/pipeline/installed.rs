//! The stages the proxy listener runs (`Stages::new`), one line per stage:
//!
//! ```text
//! (StageSlot::Rules, rules stage)       bn-g4f
//! (StageSlot::Intercept, intercept)     bn-1he
//! (StageSlot::Lua, Lua hooks)           bn-39op (M3; bn-s57n adds the headers phase in the same stage)
//! (StageSlot::Session, sessions)        bn-wef0 (M4)
//! (StageSlot::Classify, challenge tags) bn-175c (M4)
//! ```
//!
//! [`Installed::new`] has every optional stage off (tests build on it);
//! [`stages`] builds them from [`Installed`]; the engine passes the result
//! into its connection context (`engine.rs`, `ConnContext::streaming`), and
//! every listener of the engine (the browser's too) shares it. bn-1he adds
//! its field and its line under its slots.
//!
//! Owner: bn-g4f (bn-1he and bn-39op add one field and one line each).

use std::sync::Arc;

use super::stage::{Stage, StageSlot, Stages};
use crate::rules::stage::RulesStage;

/// The built-in stages, one field each.
#[derive(Debug, Clone)]
pub struct Installed {
    // bn-g4f: the rules stage.
    /// Match-and-replace rules (`crate::rules`).
    pub rules: RulesStage,
    // bn-1he: the intercept stage.
    /// Pause, edit, resume and drop (`crate::intercept`).
    pub intercept: crate::intercept::stage::InterceptStage,
    // bn-39op: the Lua stage (`crate::lua::stage`).
    /// Lua `request` and `response` hooks (`crate::lua::stage`);
    /// `LuaStage::off()` where no Lua runs.
    pub lua: crate::lua::stage::LuaStage,
    // M4 (notes/m4-layout.md): one field per bone, under its own slot.
    // bn-wef0: the session stage (`crate::sessions::stage`, `StageSlot::Session`).
    /// Sessions on job listeners (`crate::sessions::stage`);
    /// `SessionStage::off()` where no session applies.
    pub session: crate::sessions::stage::SessionStage,

    // bn-175c: the challenge tag stage (`crate::challenge`, `StageSlot::Classify`).
    /// Challenge tags (`crate::challenge`); `ChallengeStage::off()` where
    /// nothing is classified.
    pub challenge: crate::challenge::ChallengeStage,
}

impl Installed {
    /// `rules` and `intercept` with every optional stage off (no Lua, no
    /// sessions, and each later stage's own off state): what a test or a
    /// listener without those features installs. A caller that needs one
    /// on sets it with struct update syntax (`Installed { lua,
    /// ..Installed::new(rules, intercept) }`), so a new stage's field
    /// touches only this constructor.
    #[must_use]
    pub fn new(rules: RulesStage, intercept: crate::intercept::stage::InterceptStage) -> Self {
        Self {
            rules,
            intercept,
            lua: crate::lua::stage::LuaStage::off(),
            // M4: one line per bone, under its own slot.
            // bn-wef0: the session stage.
            session: crate::sessions::stage::SessionStage::off(),

            // bn-175c: the challenge tag stage.
            challenge: crate::challenge::ChallengeStage::off(),
        }
    }
}

/// The listener's stages, in slot order (`Stages::new` sorts them).
#[must_use]
pub fn stages(installed: &Installed) -> Stages {
    Stages::new(vec![
        // bn-g4f: the rules stage.
        (
            StageSlot::Rules,
            Arc::new(installed.rules.clone()) as Arc<dyn Stage>,
        ),
        // bn-1he: the intercept stage.
        (
            StageSlot::Intercept,
            Arc::new(installed.intercept.clone()) as Arc<dyn Stage>,
        ),
        // bn-39op: the Lua stage.
        (
            StageSlot::Lua,
            Arc::new(installed.lua.clone()) as Arc<dyn Stage>,
        ),
        // M4 (notes/m4-layout.md): one line per bone, under its own slot.
        // bn-wef0: the session stage.
        (
            StageSlot::Session,
            Arc::new(installed.session.clone()) as Arc<dyn Stage>,
        ),
        // bn-175c: the challenge tag stage.
        (
            StageSlot::Classify,
            Arc::new(installed.challenge.clone()) as Arc<dyn Stage>,
        ),
    ])
}
