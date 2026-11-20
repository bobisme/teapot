//! The stages the proxy listener runs (`Stages::new`), one line per stage:
//!
//! ```text
//! (StageSlot::Rules, rules stage)       bn-g4f
//! (StageSlot::Intercept, intercept)     bn-1he
//! ```
//!
//! bn-g4f writes the function and passes its result into the engine's connection
//! context (one line in `engine.rs`). bn-1he adds its one line here; if it lands
//! first, it writes the function in this shape and bn-g4f adds the rules line.
//!
//! Owner: bn-g4f. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
