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
//! `api/scope.rs` and `api/log.rs`; bn-1gbx added [`ScriptLog`] (`t.log`),
//! [`StoreError::BadKey`], and [`attach`] / [`of`] (how a state is given
//! its [`EngineAccess`]).

use std::fmt;
use std::sync::Arc;

use mlua::Lua;
use serde_json::Value;
use teapot_core::session::Secret;

/// Why a `t.store` write was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// One value is larger than the cap (64 KiB, bn-1gbx).
    #[error(
        "t.store: the value is {size} bytes or more as JSON; one value may be at most {cap} bytes"
    )]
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
    /// The key is not 1 to 256 bytes of text (bn-1gbx).
    #[error("t.store: {0}")]
    BadKey(String),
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

/// The level of a `t.log` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// `t.log.debug`.
    Debug,
    /// `t.log.info`.
    Info,
    /// `t.log.warn`.
    Warn,
    /// `t.log.error`.
    Error,
}

impl LogLevel {
    /// Every level, as `t.log` names its functions.
    pub const ALL: [Self; 4] = [Self::Debug, Self::Info, Self::Warn, Self::Error];

    /// The function's name in `t.log`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Where `t.log` lines go: the engine's log and the script's health record
/// (bn-1gbx). The engine escapes, bounds and rate-limits; a call never
/// blocks.
pub trait ScriptLog: Send + Sync {
    /// One line of `script`. `message` is the script's bytes as given (not
    /// escaped, possibly not UTF-8), at most `api::log::INPUT_MAX` bytes.
    fn log(&self, script: &str, level: LogLevel, message: &[u8]);
}

/// One cookie of a session as a script sees it (bn-1vwh): its identity, never
/// its value unless the check state asked for values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieInfo {
    /// The cookie's name.
    pub name: String,
    /// The domain it belongs to.
    pub domain: String,
    /// Its path.
    pub path: String,
    /// Sent only to exactly `domain`.
    pub host_only: bool,
    /// Sent only to secure origins.
    pub secure: bool,
    /// `HttpOnly`.
    pub http_only: bool,
    /// When it expires, in Unix seconds; `None` for a session cookie.
    pub expires: Option<i64>,
    /// The value, only in the check state with `values = true`. A
    /// [`Secret`]: its `Debug` prints nothing of it.
    pub value: Option<Secret>,
}

/// A named credential of a session (an extra header or a secret) as a script
/// sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedInfo {
    /// The header or secret name.
    pub name: String,
    /// The value, only in the check state with `values = true`.
    pub value: Option<Secret>,
}

/// A session as `t.sessions.list()` and `t.sessions.get` give it (bn-1vwh).
///
/// Names, state and origins; cookie, header and secret NAMES. A value is in
/// it only when the check state asked for values (and then every value is a
/// [`Secret`], so a `Debug` of this prints none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The session's name.
    pub name: String,
    /// `active` or `paused`.
    pub state: String,
    /// Why it is paused, in words (no secret value).
    pub reason: Option<String>,
    /// The flows that showed it, when paused.
    pub evidence: Vec<u64>,
    /// Where the headers and secrets may go (the origin rule), as text.
    pub origins: Vec<String>,
    /// The cookies in the jar.
    pub cookies: Vec<CookieInfo>,
    /// The extra headers.
    pub headers: Vec<NamedInfo>,
    /// The credential secrets; `None` where the names are not known
    /// without waiting (the hook state).
    pub secrets: Option<Vec<NamedInfo>>,
}

/// What `t.sessions` reads without waiting: the sessions in memory, in
/// either state (bn-1vwh). Never a value. The engine implements it over its
/// session registry.
pub trait SessionView: Send + Sync {
    /// Every session, sorted by name.
    fn list(&self) -> Vec<SessionInfo>;
    /// One session by name.
    fn get(&self, name: &str) -> Option<SessionInfo>;
}

/// What both states are given at start: the engine's services.
#[derive(Clone)]
pub struct EngineAccess {
    /// `t.store`.
    pub store: Arc<dyn ScriptStore>,
    /// `t.scope`.
    pub scope: Arc<dyn ScopeView>,
    /// `t.log` (bn-1gbx).
    pub log: Arc<dyn ScriptLog>,
    /// `t.sessions` in a hook, and the names it reads (bn-1vwh); `None`
    /// where there is no engine (`scripts check`, unit tests): the list is
    /// empty.
    pub sessions: Option<Arc<dyn SessionView>>,
}

impl fmt::Debug for EngineAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineAccess").finish_non_exhaustive()
    }
}

/// Gives the state `lua` the engine's services, on its own thread, before
/// any script runs (the engine wraps each state's set-up with this).
pub fn attach(lua: &Lua, access: EngineAccess) {
    lua.set_app_data(access);
}

/// The services [`attach`] gave `lua`; `None` in a state with no engine
/// (`scripts check`, unit tests).
#[must_use]
pub fn of(lua: &Lua) -> Option<EngineAccess> {
    lua.app_data_ref::<EngineAccess>().map(|a| a.clone())
}
