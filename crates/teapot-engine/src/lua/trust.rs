//! Trust by digest for project scripts (plan 8.3, 13; bn-2o5i).
//!
//! The loader refuses any project script whose digest (the file and every
//! project file it `require`s; `teapot_lua::Digest`, SHA-256) is not
//! approved: nothing in it runs, not even its top level. Approvals are the
//! M2 store (`crate::approval`, bn-1f9), its key generalised to kind, path
//! and digest (bn-2o5i owns that change; map-local rules keep working). User
//! and bundled scripts need no approval (lead decision). A watcher polls at
//! the config watcher's interval and disables a changed script at once,
//! with `EngineEvent::ScriptDisabled`, a log line and a TUI toast.
//!
//! Owner: bn-2o5i.
