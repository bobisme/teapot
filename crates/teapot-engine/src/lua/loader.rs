//! Loading scripts in the engine (plan 8.3; bn-3vtc).
//!
//! The three directories (bundled, `~/.config/teapot/scripts/`,
//! `.teapot/scripts/` of the project), each project file checked against
//! trust first (`super::trust`, bn-2o5i), then `teapot_lua::loader` loads
//! the set into both states and the new generation is swapped in at once:
//! hooks (with compiled filters) and commands of one script are replaced
//! together. Publishes `EngineEvent::ScriptsChanged` on the bus. `scripts
//! reload` (bn-3j1u) calls this.
//!
//! Owner: bn-3vtc.
