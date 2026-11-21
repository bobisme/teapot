//! Engine services a script reads without waiting, from either state.
//!
//! `t.store` (per-script key/value), `t.scope` (the confirmed scope) and
//! `t.log` (the engine's log).
//!
//! The two states share no globals (plan 8, risk 12); [`ScriptStore`] is the
//! shared state. The engine backs it with an in-memory map per script
//! behind a lock, written through to the project store off the hot path
//! (bn-1gbx). A hook reads it without waiting on I/O.
//!
//! Owner: bn-3pqx (the traits). bn-1gbx implements them in
//! `engine/lua/access.rs` and adds the Lua side in `api/store.rs`,
//! `api/scope.rs` and `api/log.rs`.

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

/// Why a `t.store` write was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// One value is larger than the cap (64 KiB, bn-1gbx).
    #[error("t.store: the value is {size} bytes; one value may be at most {cap} bytes")]
    ValueTooLarge {
        /// Its encoded size.
        size: usize,
        /// The cap.
        cap: usize,
    },
    /// The script's store would pass its cap (1 MiB, bn-1gbx).
    #[error("t.store: this script's store would be {size} bytes; it may be at most {cap} bytes")]
    ScriptFull {
        /// The size after the write.
        size: usize,
        /// The cap.
        cap: usize,
    },
    /// The value is not JSON-compatible (a function, userdata, a cycle).
    #[error("t.store: {0}")]
    NotStorable(String),
}

/// Per-script key/value storage, visible from both states.
pub trait ScriptStore: Send + Sync {
    /// The value of `key` in `script`'s store.
    fn get(&self, script: &str, key: &str) -> Option<Value>;
    /// Sets `key`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when a cap would be passed.
    fn set(&self, script: &str, key: &str, value: Value) -> Result<(), StoreError>;
    /// Removes `key`; true if it was there.
    fn delete(&self, script: &str, key: &str) -> bool;
    /// Every key of `script`'s store, sorted.
    fn keys(&self, script: &str) -> Vec<String>;
}

/// The confirmed scope, as `t.scope` reads it.
pub trait ScopeView: Send + Sync {
    /// True when `url_or_host` is in scope.
    fn contains(&self, url_or_host: &str) -> bool;
    /// The entries, as `teapot scope list` prints them.
    fn list(&self) -> Vec<String>;
}

/// What both states are given at start: the engine's services.
#[derive(Clone)]
pub struct EngineAccess {
    /// `t.store`.
    pub store: Arc<dyn ScriptStore>,
    /// `t.scope`.
    pub scope: Arc<dyn ScopeView>,
}

impl fmt::Debug for EngineAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineAccess").finish_non_exhaustive()
    }
}
