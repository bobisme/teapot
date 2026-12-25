//! `t.on(event, {filter = ...}, fn)`: hook registration (plan 8.2; bn-2430).
//!
//! Records a [`crate::registrations::HookReg`] for the loader and keeps the
//! function in the state (hook role: callable by [`crate::handoff::HookRef`];
//! check role: `start`/`stop` only). The filter is compiled with the M1
//! filter language (`teapot_core::filter::parse`) at load: a bad filter, or
//! an event name not in [`crate::handoff::HookEvent::ALL`], fails the load
//! with the filter's own error or the list of valid names. Hooks of one
//! event run in load order, each seeing the previous one's edits.
//!
//! # The three parts
//!
//! - **Registration** ([`install`], [`begin`], [`finish`]): `t.on` checks its
//!   arguments, compiles the filter and records the hook for the script that
//!   is loading. It works only while a script's top level runs (between
//!   [`begin`] and [`finish`]); anywhere else it raises.
//! - **Selection** ([`HookTable`], `Send + Sync`, no Lua value): the engine
//!   evaluates the compiled filters in Rust, on its own task, before it
//!   sends anything. [`HookTable::plan`] gives `None` when no hook matches,
//!   and then nothing is handed to the hook thread: a flow that matches no
//!   hook never crosses into Lua (plan risk 12; notes/m3-layout.md, Lua
//!   thread rules).
//! - **Dispatch** ([`ScriptDispatch`], on the hook thread): runs the hooks a
//!   call names, in load order, all on one flow object, so each hook sees
//!   the edits of the ones before it.
//!
//! [`load_scripts`] ties them together for a list of scripts in one shared
//! environment, and [`setup`] wraps it as a [`crate::hook::Setup`] for
//! [`crate::hook::HookHost::start`]. Both are the minimal loader the host
//! runs until bn-3vtc's (`loader/`: discovery, a `_ENV` per file, both
//! states, atomic swap), which reuses [`begin`], [`finish`] and
//! [`assemble`].
//!
//! Owner: bn-2430. Installed from `api/mod.rs` under its slot.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc;

use mlua::{AnyUserData, Function, Lua, MultiValue, Table, Value};
use teapot_core::filter::error::nearest;
use teapot_core::filter::eval::{
    BodySide, BodyText, FlowContext, Matcher, Scratch, is_binary_body,
};
use teapot_core::flow::Flow;
use teapot_core::noise::NoiseClass;

use crate::api::Role;
use crate::api::reference::{ApiEntry, Availability};
use crate::error::{ErrorKind, ScriptError};
use crate::flow::edit::{change_of, checkpoint_of, hook_flow_object_for, restore};
use crate::handoff::{BodyState, FlowChange, FlowSnapshot, HookCall, HookEvent, HookRef};
use crate::hook::{Dispatch, HOST_SCRIPT, HookFailure, Setup, script_error, spent};
use crate::registrations::{HookReg, Registrations};
use crate::script::Generation;

/// The keys the options table of `t.on` takes.
pub const OPTIONS: &[&str] = &["filter"];

/// The reference row of `t.on` (`api/reference.rs`, slot bn-2430).
pub const REFERENCE: ApiEntry = ApiEntry {
    name: "t.on",
    availability: Availability::Both,
    signature: "t.on(event, [{filter = \"...\"},] function(flow) ... end)",
    summary: "Register a hook at a script's top level. Events: request_headers, request, response_headers, response, websocket_message, flow_error, tls_connect, start, stop. The filter (the `flows list` language) is checked when the script loads and evaluated before Lua is called: a flow that matches no hook never reaches Lua. Hooks of one event run in load order on one flow object.",
};

/// The valid event names, comma-separated, in plan order (load errors).
#[must_use]
pub fn event_names() -> String {
    HookEvent::ALL.map(HookEvent::as_str).join(", ")
}

/// A registration `t.on` refused: what is wrong and the line of the call.
///
/// Raised into Lua as an external error, so a load fails with it (or a
/// script that wants to can `pcall` it); [`load_error`] turns it back into a
/// [`ScriptError`] of kind [`ErrorKind::Load`] at `line`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct OnError {
    /// The message: for a bad filter, the filter's own error with the
    /// filter line, a caret under the token, and the nearest field.
    pub message: String,
    /// The line of the `t.on` call, when Lua knows it.
    pub line: Option<u32>,
}

impl fmt::Display for OnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// One hook a script registered, as the state keeps it until [`assemble`].
pub struct Collected {
    /// What was registered (event, filter text, line).
    pub reg: HookReg,
    /// The compiled filter; `None` matches every flow.
    pub filter: Option<Matcher>,
    /// The function; `None` where this role never calls it (a check-state
    /// `request` hook, any hook in the lint role).
    pub function: Option<Function>,
}

impl fmt::Debug for Collected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Collected")
            .field("reg", &self.reg)
            .field("filtered", &self.filter.is_some())
            .field("callable", &self.function.is_some())
            .finish()
    }
}

/// What one script's top level registered with `t.on`, in call order.
#[derive(Debug)]
pub struct ScriptHooks {
    /// The script's name.
    pub name: String,
    /// The hooks, in registration order.
    pub hooks: Vec<Collected>,
}

impl ScriptHooks {
    /// The registrations, for the loader and `scripts list`.
    #[must_use]
    pub fn registrations(&self) -> Registrations {
        Registrations {
            hooks: self.hooks.iter().map(|h| h.reg.clone()).collect(),
            ..Registrations::default()
        }
    }
}

/// The per-state collector (Lua app data): which role, which script is
/// loading.
struct Collector {
    role: Role,
    loading: Option<ScriptHooks>,
}

/// Installs `t.on` into `t` for a state of `role`.
///
/// # Errors
///
/// A Lua error while making the function (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    if lua.app_data_ref::<Collector>().is_none() {
        lua.set_app_data(Collector {
            role,
            loading: None,
        });
    }
    t.set(
        "on",
        lua.create_function(|lua, args: MultiValue| on(lua, args))?,
    )
}

/// Starts collecting the registrations of `script`, whose top level runs
/// next. A script still being collected is dropped.
pub fn begin(lua: &Lua, script: &str) {
    let fresh = ScriptHooks {
        name: script.to_owned(),
        hooks: Vec::new(),
    };
    match lua.app_data_mut::<Collector>() {
        Some(mut c) => c.loading = Some(fresh),
        None => {
            lua.set_app_data(Collector {
                role: Role::Hook,
                loading: Some(fresh),
            });
        }
    }
}

/// The name of the script whose top level runs now (between [`begin`] and
/// [`finish`]), for the APIs that act for a script (`t.store`, `t.log`;
/// bn-1gbx).
#[must_use]
pub fn loading(lua: &Lua) -> Option<String> {
    lua.app_data_ref::<Collector>()?
        .loading
        .as_ref()
        .map(|l| l.name.clone())
}

/// Ends the collection [`begin`] started and returns what the script
/// registered; `None` when nothing was being collected.
#[must_use]
pub fn finish(lua: &Lua) -> Option<ScriptHooks> {
    lua.app_data_mut::<Collector>()?.loading.take()
}

/// `t.on(event, [options,] fn)`.
fn on(lua: &Lua, args: MultiValue) -> mlua::Result<()> {
    // The closure must be generic over the `Debug` lifetime; a method path is not.
    #[allow(
        clippy::redundant_closure_for_method_calls,
        reason = "higher-ranked lifetime"
    )]
    let line = lua
        .inspect_stack(1, |d| d.current_line())
        .flatten()
        .and_then(|l| u32::try_from(l).ok());
    let refuse = |message: String| mlua::Error::external(OnError { message, line });
    let mut args = args.into_iter();
    let (event, second, third) = (args.next(), args.next(), args.next());
    let name = match event {
        Some(Value::String(s)) => s.to_string_lossy(),
        _ => {
            return Err(refuse(format!(
                "t.on needs an event name first (one of {}); t.on(event, [{{filter = \"...\"}},] function)",
                event_names()
            )));
        }
    };
    let Some(event) = HookEvent::parse(&name) else {
        let hint = nearest(&name, HookEvent::ALL.map(HookEvent::as_str))
            .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
        return Err(refuse(format!(
            "t.on: unknown event `{name}`.{hint} Valid events are: {}",
            event_names()
        )));
    };
    let (options, function) = match (second, third) {
        (Some(Value::Function(f)), None | Some(Value::Nil)) => (None, f),
        (Some(Value::Table(o)), Some(Value::Function(f))) => (Some(o), f),
        _ => {
            return Err(refuse(format!(
                "t.on(\"{name}\") needs a function, after an optional options table: t.on(\"{name}\", [{{filter = \"...\"}},] function(flow) ... end)"
            )));
        }
    };
    let filter = match options {
        Some(o) => filter_option(&name, &o).map_err(refuse)?,
        None => None,
    };
    if filter.is_some() && matches!(event, HookEvent::Start | HookEvent::Stop) {
        return Err(refuse(format!(
            "t.on(\"{name}\"): the {name} hook has no flow, so it takes no filter"
        )));
    }
    let compiled = match &filter {
        Some(text) => Some(compile(&name, text).map_err(refuse)?),
        None => None,
    };
    let Some(mut collector) = lua.app_data_mut::<Collector>() else {
        return Err(mlua::Error::runtime(NOT_LOADING));
    };
    let keep = match collector.role {
        Role::Hook => true,
        Role::Check => matches!(event, HookEvent::Start | HookEvent::Stop),
        Role::Lint => false,
    };
    let Some(loading) = collector.loading.as_mut() else {
        drop(collector);
        return Err(mlua::Error::runtime(NOT_LOADING));
    };
    loading.hooks.push(Collected {
        reg: HookReg {
            event,
            filter,
            line,
        },
        filter: compiled,
        function: keep.then_some(function),
    });
    drop(collector);
    Ok(())
}

/// What `t.on` raises outside a script's top level (inside a hook, say).
const NOT_LOADING: &str = "t.on can only be called while a script loads (at its top level)";

/// The `filter` of an options table; unknown keys are refused.
fn filter_option(event: &str, options: &Table) -> Result<Option<String>, String> {
    let mut filter = None;
    for pair in options.pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let key = match key {
            Value::String(s) => s.to_string_lossy(),
            other => {
                return Err(format!(
                    "t.on(\"{event}\"): option keys are names ({}), not {}",
                    OPTIONS.join(", "),
                    other.type_name()
                ));
            }
        };
        match (key.as_str(), value) {
            ("filter", Value::String(s)) => filter = Some(s.to_string_lossy()),
            ("filter", other) => {
                return Err(format!(
                    "t.on(\"{event}\"): `filter` must be a string, not {}",
                    other.type_name()
                ));
            }
            (other, _) => {
                let hint = nearest(other, OPTIONS.iter().copied())
                    .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
                return Err(format!(
                    "t.on(\"{event}\"): unknown option `{other}`.{hint} Options are: {}",
                    OPTIONS.join(", ")
                ));
            }
        }
    }
    Ok(filter)
}

/// Compiles a hook's filter, or the filter's own error: the message, the
/// filter line with a caret under the token, and the help line (which
/// names the nearest field).
fn compile(event: &str, text: &str) -> Result<Matcher, String> {
    teapot_core::filter::parse(text)
        .map(|f| f.matcher())
        .map_err(|e| {
            format!(
                "t.on(\"{event}\"): bad filter: {}",
                e.render(text).trim_end().trim_start_matches("error: ")
            )
        })
}

/// A Lua error from a script's top level as a load failure of `script`:
/// a `t.on` refusal at its call's line, a syntax error as
/// [`ErrorKind::Syntax`], anything else as [`ErrorKind::Load`].
#[must_use]
pub fn load_error(script: &str, error: &mlua::Error) -> ScriptError {
    if let Some(on) = error.downcast_ref::<OnError>() {
        let e = ScriptError::new(script, ErrorKind::Load, on.message.clone());
        return match on.line {
            Some(line) => e.at_line(line),
            None => e,
        };
    }
    let mut e = script_error(script, error);
    if e.kind != ErrorKind::Syntax {
        e.kind = ErrorKind::Load;
    }
    e
}

/// A compiled hook in the [`HookTable`].
#[derive(Debug, Clone)]
struct TableHook {
    at: HookRef,
    event: HookEvent,
    filter: Option<Matcher>,
    /// The line of the `t.on` call (bn-39op: a script drop names it).
    line: Option<u32>,
}

/// The hooks of a loaded set with their compiled filters, for the engine:
/// owned Rust data, no Lua value, shareable across async workers.
///
/// The engine asks [`HookTable::plan`] before every hook call: `None` means
/// no hook matched and nothing is sent to the hook thread.
#[derive(Debug)]
pub struct HookTable {
    generation: Generation,
    hooks: Vec<TableHook>,
    /// Plans made (calls the engine was told to send).
    handoffs: AtomicU64,
    /// Calls the hook thread ran, shared with the [`ScriptDispatch`].
    runs: Arc<AtomicU64>,
    /// The script whose hook the hook thread is running now, plus one; 0
    /// when none. Written by the [`ScriptDispatch`] around each hook.
    running: Arc<AtomicU32>,
    /// bn-2eis: each script's switch, shared with the [`ScriptDispatch`].
    switches: Arc<Switches>,
}

/// One script's switch (bn-2eis): whether it is disabled, and its failed
/// calls in a row as the hook thread counts them.
#[derive(Debug)]
struct Switch {
    name: String,
    /// Set by a disabler (health, the watchdog, the trust watcher, or the
    /// hook thread at the threshold); while set, the hook thread skips the
    /// script in every call, queued before or after.
    off: AtomicBool,
    /// Failed calls in a row: the hook thread adds its errors and limits
    /// and clears it on a call that ran clean; the engine adds the
    /// timeouts and full queues it blames on the script
    /// ([`HookTable::charge`]).
    run: AtomicU32,
}

/// The switches of one set, by `HookRef::script` (bn-2eis).
///
/// Why on the hook thread: the engine counts a call's outcome after its
/// reply, while the hook thread is already running the calls queued behind
/// it. A disable decided only there reaches the queue late (F2 of the M3
/// exit: 36 calls of a script disabled at 20). The hook thread counts the
/// run itself and turns the script off at the threshold before it takes
/// the next call, so the count is exact whatever the concurrency.
#[derive(Debug)]
struct Switches {
    /// Failed calls in a row that disable a script; `u32::MAX` until the
    /// engine arms the table ([`HookTable::arm`]).
    after: AtomicU32,
    scripts: Box<[Switch]>,
}

impl Switches {
    fn new(names: &[String]) -> Self {
        Self {
            after: AtomicU32::new(u32::MAX),
            scripts: names
                .iter()
                .map(|name| Switch {
                    name: name.clone(),
                    off: AtomicBool::new(false),
                    run: AtomicU32::new(0),
                })
                .collect(),
        }
    }

    fn at(&self, script: u32) -> Option<&Switch> {
        self.scripts.get(usize::try_from(script).ok()?)
    }

    fn named(&self, name: &str) -> Option<&Switch> {
        self.scripts.iter().find(|s| s.name == name)
    }

    /// Whether script `at` is off: one relaxed atomic load, no lock, no
    /// allocation (the hook thread's per-script cost on every call). Relaxed
    /// is enough: the flag publishes no other data, and a flag set on the
    /// hook thread itself is seen by its next call in program order.
    fn is_off(&self, at: u32) -> bool {
        self.at(at).is_some_and(|s| s.off.load(Ordering::Relaxed))
    }

    /// One more failure in `switch`'s run; true when it turned the script
    /// off (the run reached the threshold and it was on).
    fn fail(&self, switch: &Switch) -> bool {
        let run = switch
            .run
            .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                Some(r.saturating_add(1))
            })
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        run >= self.after.load(Ordering::Acquire) && !switch.off.swap(true, Ordering::AcqRel)
    }

    /// A call of `switch`'s script ran clean: the run starts again. No
    /// write when it is already 0 (the common case).
    fn clean(switch: &Switch) {
        if switch.run.load(Ordering::Relaxed) != 0 {
            switch.run.store(0, Ordering::Release);
        }
    }
}

/// A hook call the engine should send: the fields of the engine's
/// `HookRequest` (`engine/lua/call.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPlan {
    /// The set the hooks were matched in.
    pub generation: Generation,
    /// Which event.
    pub event: HookEvent,
    /// The hooks whose filter matched, in load order (never empty).
    pub hooks: Vec<HookRef>,
    /// The flow; `None` for `start` and `stop`.
    pub flow: Option<Box<FlowSnapshot>>,
}

impl HookTable {
    /// A table with no hooks: every plan is `None`.
    #[must_use]
    pub fn empty(generation: Generation) -> Self {
        Self {
            generation,
            hooks: Vec::new(),
            handoffs: AtomicU64::new(0),
            runs: Arc::new(AtomicU64::new(0)),
            running: Arc::new(AtomicU32::new(0)),
            switches: Arc::new(Switches::new(&[])),
        }
    }

    /// Arms the hook thread's disable (bn-2eis): a script whose run of
    /// failed calls reaches `after` is turned off on the hook thread, before
    /// it takes the next call. A script whose run already reached it is
    /// turned off now. Until armed a table never turns a script off itself.
    pub fn arm(&self, after: u32) {
        self.switches.after.store(after, Ordering::Release);
        for s in &self.switches.scripts {
            if s.run.load(Ordering::Acquire) >= after {
                s.off.store(true, Ordering::Release);
            }
        }
    }

    /// Turns the script called `name` off (bn-2eis: health, the watchdog,
    /// the trust watcher): from now on the hook thread skips it in every
    /// call of this set, those already queued included. False when the set
    /// has no such script.
    pub fn switch_off(&self, name: &str) -> bool {
        self.switches.named(name).is_some_and(|s| {
            s.off.store(true, Ordering::Release);
            true
        })
    }

    /// Turns every script of the set off (Lua is off).
    pub fn switch_off_all(&self) {
        for s in &self.switches.scripts {
            s.off.store(true, Ordering::Release);
        }
    }

    /// Turns every script on again with an empty run: what a reload does
    /// (the only thing besides trusting again that enables a script; a
    /// reload's table may have inherited a kept script's switch).
    pub fn switch_all_on(&self) {
        for s in &self.switches.scripts {
            s.run.store(0, Ordering::Release);
            s.off.store(false, Ordering::Release);
        }
    }

    /// Whether the script called `name` is off in this set.
    #[must_use]
    pub fn is_switched_off(&self, name: &str) -> bool {
        self.switches
            .named(name)
            .is_some_and(|s| s.off.load(Ordering::Acquire))
    }

    /// Failed calls in a row of the script called `name`, as the hook
    /// thread and [`Self::charge`] counted them; `None` when the set has no
    /// such script.
    #[must_use]
    pub fn failures_in_a_row(&self, name: &str) -> Option<u32> {
        self.switches
            .named(name)
            .map(|s| s.run.load(Ordering::Acquire))
    }

    /// One failure the hook thread cannot see (a timeout or a full queue the
    /// engine blames on the script called `name`) added to its run; true
    /// when that turned it off.
    pub fn charge(&self, name: &str) -> bool {
        self.switches
            .named(name)
            .is_some_and(|s| self.switches.fail(s))
    }

    /// Makes the run of the script called `name` at least `run` (a record
    /// kept across a set swap).
    pub fn seed(&self, name: &str, run: u32) {
        if let Some(s) = self.switches.named(name) {
            s.run.fetch_max(run, Ordering::AcqRel);
        }
    }

    /// Takes over `from`'s threshold, and its switch for each script that
    /// `kept` says is the same revision in both sets (a swap that keeps it:
    /// the trust watcher's, a reload's failed load): a disabled script stays
    /// disabled across the swap, for the calls queued across it too.
    pub fn inherit(&self, from: &Self, kept: impl Fn(&str) -> bool) {
        self.switches.after.store(
            from.switches.after.load(Ordering::Acquire),
            Ordering::Release,
        );
        for s in &self.switches.scripts {
            if !kept(&s.name) {
                continue;
            }
            if let Some(old) = from.switches.named(&s.name) {
                s.run
                    .store(old.run.load(Ordering::Acquire), Ordering::Release);
                s.off
                    .store(old.off.load(Ordering::Acquire), Ordering::Release);
            }
        }
    }

    /// The index (`HookRef::script`) of the script whose hook the hook
    /// thread is running at this moment, `None` between hooks and when
    /// idle. Readable from any thread, one atomic load: the engine charges
    /// a timeout or a full queue to the script that holds the thread.
    #[must_use]
    pub fn running_script(&self) -> Option<u32> {
        self.running.load(Ordering::Acquire).checked_sub(1)
    }

    /// The set this table was built from.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// The number of hooks, all events.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.hooks.len()
    }

    /// True when no script registered a hook.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }

    /// True when some hook is registered for `event`, whatever its filter:
    /// when false, the engine need not even build a snapshot.
    #[must_use]
    pub fn wants(&self, event: HookEvent) -> bool {
        self.hooks.iter().any(|h| h.event == event)
    }

    /// bn-2476: false only when it is certain that no hook of `event` (a
    /// request event: `request` or `request_headers`) matches a flow whose
    /// request is `request` going to `destination`, so the engine need not
    /// build a snapshot nor buffer the body for this table.
    ///
    /// Every hook of the event must have a filter that is false on the head
    /// alone (`Matcher::on_request_head`: `host`, `method`, `path`,
    /// `scheme`, `port`, `url`, `header`, `type` decided from the head, in
    /// three values). A hook with no filter, a filter the head decides true,
    /// or one that reads anything more (scope, noise, body, tags, ...) makes
    /// it true, as does any other event: the full evaluation
    /// ([`HookTable::matching`] on a snapshot) then decides, as before.
    #[must_use]
    pub fn may_match_request_head(
        &self,
        event: HookEvent,
        request: &teapot_core::flow::Request,
        destination: Option<&teapot_core::flow::Destination>,
    ) -> bool {
        if !matches!(event, HookEvent::Request | HookEvent::RequestHeaders) {
            return self.wants(event);
        }
        let mut scratch = Scratch::new();
        self.hooks.iter().filter(|h| h.event == event).any(|h| {
            h.filter.as_ref().is_none_or(|m| {
                m.on_request_head(&mut scratch, request, destination) != Some(false)
            })
        })
    }

    /// The hooks of `event` whose filter matches `flow`, in load order.
    /// With no flow (`start`, `stop`), every hook of the event.
    ///
    /// Filters see the snapshot: `in:scope` is [`FlowSnapshot::in_scope`],
    /// body terms read the snapshot's decoded bodies (a body not read,
    /// streamed or too large is unavailable, so a body term is false), the
    /// rest is the flow record as in `flows list`.
    #[must_use]
    pub fn matching(&self, event: HookEvent, flow: Option<&FlowSnapshot>) -> Vec<HookRef> {
        let mut scratch = Scratch::new();
        self.hooks
            .iter()
            .filter(|h| h.event == event)
            .filter(|h| match (&h.filter, flow) {
                (None, _) => true,
                (Some(m), Some(snap)) => {
                    m.matches_with(&mut scratch, &snap.flow, &SnapshotContext { snap })
                }
                (Some(_), None) => false,
            })
            .map(|h| h.at)
            .collect()
    }

    /// The call to send for `event` on `flow`, or `None` when no hook
    /// matches: then the engine sends nothing and the flow goes on
    /// unedited without touching the hook thread.
    #[must_use]
    pub fn plan(&self, event: HookEvent, flow: Option<FlowSnapshot>) -> Option<HookPlan> {
        if !self.wants(event) {
            return None;
        }
        let hooks = self.matching(event, flow.as_ref());
        if hooks.is_empty() {
            return None;
        }
        self.handoffs.fetch_add(1, Ordering::Relaxed);
        Some(HookPlan {
            generation: self.generation,
            event,
            hooks,
            flow: flow.map(Box::new),
        })
    }

    /// The line of the `t.on` call that registered `at`, when known.
    #[must_use]
    pub fn line(&self, at: HookRef) -> Option<u32> {
        self.hooks.iter().find(|h| h.at == at).and_then(|h| h.line)
    }

    /// As [`HookTable::plan`] for a flow, but a flow no hook matches is
    /// handed back, so the caller can put back what it moved into the
    /// snapshot (bn-39op: the stage moves the body in rather than copy it).
    ///
    /// # Errors
    ///
    /// The snapshot, unchanged, when no hook of `event` matches it.
    pub fn plan_or_back(
        &self,
        event: HookEvent,
        flow: FlowSnapshot,
    ) -> Result<HookPlan, Box<FlowSnapshot>> {
        if !self.wants(event) {
            return Err(Box::new(flow));
        }
        let hooks = self.matching(event, Some(&flow));
        if hooks.is_empty() {
            return Err(Box::new(flow));
        }
        self.handoffs.fetch_add(1, Ordering::Relaxed);
        Ok(HookPlan {
            generation: self.generation,
            event,
            hooks,
            flow: Some(Box::new(flow)),
        })
    }

    /// How many plans this table made: the hand-offs the engine was told to
    /// send.
    #[must_use]
    pub fn handoffs(&self) -> u64 {
        self.handoffs.load(Ordering::Relaxed)
    }

    /// How many calls of this set the hook thread ran (counted by its
    /// [`ScriptDispatch`]).
    #[must_use]
    pub fn calls_run(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }
}

/// What filters know beyond the flow record: the snapshot's scope flag, its
/// noise class and its decoded bodies.
struct SnapshotContext<'a> {
    snap: &'a FlowSnapshot,
}

impl FlowContext for SnapshotContext<'_> {
    fn in_scope(&self, _: &Flow) -> bool {
        self.snap.in_scope
    }

    /// `noise:` and `is:noise`: the class the engine's stage classified the
    /// flow in hand with (bn-39op, `engine/noise.rs`) and put on the
    /// snapshot, as it will be stored.
    fn noise(&self, _: &Flow) -> NoiseClass {
        self.snap.flow.annotations.noise
    }

    fn body_text<'b>(&'b self, _: &'b Flow, side: BodySide, max: usize) -> BodyText<'b> {
        let state = match side {
            BodySide::Request => &self.snap.request_body,
            BodySide::Response => &self.snap.response_body,
        };
        match state {
            BodyState::None => BodyText::Absent,
            BodyState::Buffered { decoded, .. } if is_binary_body(decoded) => BodyText::Binary,
            BodyState::Buffered { decoded, .. } => BodyText::Text(String::from_utf8_lossy(
                decoded.get(..max).unwrap_or(decoded),
            )),
            BodyState::NotRead | BodyState::Streamed | BodyState::TooLarge | BodyState::Pending => {
                BodyText::Unavailable
            }
        }
    }
}

/// The production [`Dispatch`]: the loaded scripts' hook functions by
/// [`HookRef`]. Lives on the hook thread (it holds Lua functions).
pub struct ScriptDispatch {
    generation: Generation,
    /// Script names, by `HookRef::script`.
    scripts: Vec<String>,
    /// Functions, by `HookRef::script` then `HookRef::hook`.
    functions: Vec<Vec<Option<Function>>>,
    runs: Arc<AtomicU64>,
    /// Shared with the [`HookTable`] ([`HookTable::running_script`]).
    running: Arc<AtomicU32>,
    /// bn-2eis: shared with the [`HookTable`].
    switches: Arc<Switches>,
}

/// Clears the running marker when a call ends, however it ends.
struct Running<'a>(&'a AtomicU32);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

impl fmt::Debug for ScriptDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptDispatch")
            .field("generation", &self.generation)
            .field("scripts", &self.scripts)
            .finish_non_exhaustive()
    }
}

impl ScriptDispatch {
    fn function(&self, at: HookRef) -> Option<(&str, &Function)> {
        let script = usize::try_from(at.script).ok()?;
        let hook = usize::try_from(at.hook).ok()?;
        let f = self.functions.get(script)?.get(hook)?.as_ref()?;
        Some((self.scripts.get(script)?.as_str(), f))
    }
}

impl Dispatch for ScriptDispatch {
    fn run(&mut self, lua: &Lua, call: HookCall) -> Result<FlowChange, Box<HookFailure>> {
        self.runs.fetch_add(1, Ordering::Relaxed);
        if call.generation != self.generation {
            // A call matched against another set (rule 9): run nothing.
            tracing::debug!(op = %call.op, ?call.generation, "a hook call for another script set; dropped");
            return Ok(FlowChange::default());
        }
        let HookCall {
            op,
            event,
            mut hooks,
            flow,
            ..
        } = call;
        // bn-2eis: a script disabled since the call was planned is skipped.
        let skipped = self.withhold(&mut hooks);
        if hooks.is_empty() {
            return Ok(FlowChange {
                skipped,
                ..FlowChange::default()
            });
        }
        let ran = self.run_hooks(lua, (op, event), &hooks, flow);
        self.tally(&hooks, &ran);
        match ran {
            Ok(mut change) => {
                change.skipped = skipped;
                Ok(change)
            }
            Err(mut failure) => {
                failure.partial.skipped = skipped;
                Err(failure)
            }
        }
    }
}

impl ScriptDispatch {
    /// Takes the hooks of the scripts that are off out of `hooks` and names
    /// those scripts (bn-2eis). Each script's switch is read once per call:
    /// its hooks are adjacent (load order), so a disable that lands mid-call
    /// never cuts a script in half.
    fn withhold(&self, hooks: &mut Vec<HookRef>) -> Vec<String> {
        let mut skipped: Vec<String> = Vec::new();
        let mut last: Option<(u32, bool)> = None;
        hooks.retain(|at| {
            let off = match last {
                Some((script, off)) if script == at.script => off,
                _ => {
                    let off = self.switches.is_off(at.script);
                    last = Some((at.script, off));
                    if off
                        && let Some(name) = self.switches.at(at.script).map(|s| &s.name)
                        && !skipped.contains(name)
                    {
                        skipped.push(name.clone());
                    }
                    off
                }
            };
            !off
        });
        skipped
    }

    /// Counts the call in each script's run (bn-2eis), as health will: a
    /// script that raised (or hit a limit) fails, the scripts before a fatal
    /// failure ran clean, those after it did not run. A script whose run
    /// reaches the threshold is off before the next call is taken.
    fn tally(&self, hooks: &[HookRef], ran: &Result<FlowChange, Box<HookFailure>>) {
        let (failed, fatal): (&[ScriptError], Option<&str>) = match ran {
            Ok(change) => (&change.failed, None),
            Err(failure) => (&failure.partial.failed, Some(failure.script.as_str())),
        };
        let mut last = None;
        for at in hooks {
            if last == Some(at.script) {
                continue;
            }
            last = Some(at.script);
            let Some(switch) = self.switches.at(at.script) else {
                continue;
            };
            let is_fatal = fatal == Some(switch.name.as_str());
            if is_fatal || failed.iter().any(|e| e.script == switch.name) {
                if self.switches.fail(switch) {
                    tracing::debug!(script = %switch.name.escape_debug(), "a script reached its failures in a row; the hook thread skips it from now on");
                }
            } else {
                Switches::clean(switch);
            }
            if is_fatal {
                break;
            }
        }
    }

    /// The hooks of one call, in order, on one flow object.
    fn run_hooks(
        &self,
        lua: &Lua,
        (op, event): (crate::handoff::OpId, HookEvent),
        hooks: &[HookRef],
        flow: Option<Box<FlowSnapshot>>,
    ) -> Result<FlowChange, Box<HookFailure>> {
        let first = hooks
            .first()
            .and_then(|&at| self.function(at))
            .map_or(HOST_SCRIPT, |(s, _)| s);
        // One flow object for the whole call: each hook sees the edits of the
        // ones before it (they are recorded on the object, bn-1plx). The
        // snapshot moves in; nothing is cloned.
        let flow: Option<AnyUserData> = match flow {
            Some(snap) => Some(
                hook_flow_object_for(lua, *snap, event)
                    .map_err(|cause| Box::new(HookFailure::new(first, cause)))?,
            ),
            None => None,
        };
        // What the hooks so far changed: kept for a failure after them, and
        // compared to name the hook that set the action (bn-39op).
        let mut so_far = FlowChange::default();
        let running = Arc::clone(&self.running);
        let _marker = Running(&running);
        let mut failed: Vec<ScriptError> = Vec::new();
        for (n, &at) in hooks.iter().enumerate() {
            let Some((script, function)) = self.function(at) else {
                tracing::warn!(%op, ?at, "a hook call names a hook this set does not have");
                continue;
            };
            // bn-9lfc: a script that already failed in this call runs no
            // more hooks of it (its edits are gone; one error per script).
            if failed.iter().any(|e| e.script == script) {
                continue;
            }
            // bn-9lfc: taken only when a later hook could see the object.
            let before = match &flow {
                Some(object) if n + 1 < hooks.len() => checkpoint_of(object).ok(),
                _ => None,
            };
            // bn-1gbx: `t.store` and `t.log` act for this hook's script.
            crate::api::store::running_hook(lua, script);
            running.store(at.script.saturating_add(1), Ordering::Release);
            // bn-2nel: what `start`, `stop`, `flow_error` and `tls_connect`
            // hooks are passed besides (or instead of) the flow.
            let ran = flow.as_ref().map_or_else(
                || function.call::<()>(()),
                |object| function.call::<()>(object.clone()),
            );
            // A hook that caught the limit error and returned spent the
            // call's budget: it fails, not the next hook (bn-39op). A spent
            // budget or a stop ends the call (bn-9lfc).
            if let Some(cause) = spent(lua) {
                return Err(Box::new(HookFailure {
                    script: script.to_owned(),
                    cause: ran.err().unwrap_or(cause),
                    partial: FlowChange { failed, ..so_far },
                }));
            }
            if let Err(cause) = ran {
                let error = script_error(script, &cause);
                // bn-9lfc: an ordinary error leaves the state and the budget
                // fine: this hook's edits go, the later scripts run on. Any
                // other kind (memory) ends the call as before.
                if error.kind != ErrorKind::Runtime {
                    return Err(Box::new(HookFailure {
                        script: script.to_owned(),
                        cause,
                        partial: FlowChange { failed, ..so_far },
                    }));
                }
                if let (Some(object), Some(point)) = (&flow, before) {
                    restore(object, point)
                        .map_err(|cause| Box::new(HookFailure::new(script, cause)))?;
                }
                tracing::debug!(%op, script, %error, "a hook raised; the later scripts' hooks go on");
                failed.push(error);
                continue;
            }
            if let Some(object) = &flow {
                let now =
                    change_of(object).map_err(|cause| Box::new(HookFailure::new(script, cause)))?;
                let (action_by, action_script) = if now.action == so_far.action {
                    (so_far.action_by, so_far.action_script.take())
                } else {
                    (
                        now.action.as_ref().map(|_| at),
                        now.action.as_ref().map(|_| script.to_owned()),
                    )
                };
                so_far = FlowChange {
                    action_by,
                    action_script,
                    ..now
                };
            }
        }
        so_far.failed = failed;
        Ok(so_far)
    }
}

/// Builds the engine's table and the hook thread's dispatcher from the
/// collected hooks of a set, in load order (`HookRef::script` is the index
/// in `scripts`, `HookRef::hook` the index in that script's hooks).
#[must_use]
pub fn assemble(generation: Generation, scripts: Vec<ScriptHooks>) -> (HookTable, ScriptDispatch) {
    let runs = Arc::new(AtomicU64::new(0));
    let running = Arc::new(AtomicU32::new(0));
    let mut table = Vec::new();
    let mut names = Vec::with_capacity(scripts.len());
    let mut functions = Vec::with_capacity(scripts.len());
    for (script, hooks) in (0_u32..).zip(scripts) {
        let mut fns = Vec::with_capacity(hooks.hooks.len());
        for (hook, collected) in (0_u32..).zip(hooks.hooks) {
            table.push(TableHook {
                at: HookRef { script, hook },
                event: collected.reg.event,
                filter: collected.filter,
                line: collected.reg.line,
            });
            fns.push(collected.function);
        }
        names.push(hooks.name);
        functions.push(fns);
    }
    let switches = Arc::new(Switches::new(&names));
    (
        HookTable {
            generation,
            hooks: table,
            handoffs: AtomicU64::new(0),
            runs: Arc::clone(&runs),
            running: Arc::clone(&running),
            switches: Arc::clone(&switches),
        },
        ScriptDispatch {
            generation,
            scripts: names,
            functions,
            runs,
            running,
            switches,
        },
    )
}

/// One script to load: its name and its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptText {
    /// The script's name (errors, `HookFailure::script`).
    pub name: String,
    /// The Lua source.
    pub source: String,
}

impl ScriptText {
    /// A script called `name` with `source`.
    #[must_use]
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
        }
    }
}

/// A set loaded into the hook state by [`load_scripts`].
#[derive(Debug)]
pub struct Loaded {
    /// The engine's side: compiled filters, by event.
    pub table: HookTable,
    /// The hook thread's side.
    pub dispatch: ScriptDispatch,
    /// Each script's registrations, in load order.
    pub registrations: Vec<Registrations>,
}

/// Loads `scripts` into the hook state `lua`, in order, in one shared
/// environment (`require("teapot")` gives `t`), and builds the table and
/// dispatcher of their hooks.
///
/// The minimal loader until bn-3vtc's (which gives each file its own
/// `_ENV` and loads both states).
///
/// # Errors
///
/// The first script whose top level fails: a bad event name or filter
/// ([`ErrorKind::Load`], at the line of its `t.on`), a syntax error, or any
/// other error its top level raised.
pub fn load_scripts(
    lua: &Lua,
    generation: Generation,
    scripts: &[ScriptText],
) -> Result<Loaded, ScriptError> {
    let host = |e: mlua::Error| script_error(HOST_SCRIPT, &e);
    let t = crate::api::module(lua, Role::Hook).map_err(host)?;
    let package: Table = lua.globals().get("package").map_err(host)?;
    let loaded: Table = package.get("loaded").map_err(host)?;
    loaded.set("teapot", t).map_err(host)?;
    let mut collected = Vec::with_capacity(scripts.len());
    for script in scripts {
        begin(lua, &script.name);
        let ran = lua
            .load(script.source.as_str())
            .set_name(format!("={}", script.name))
            .exec();
        let hooks = finish(lua);
        ran.map_err(|e| load_error(&script.name, &e))?;
        collected.push(hooks.unwrap_or_else(|| ScriptHooks {
            name: script.name.clone(),
            hooks: Vec::new(),
        }));
    }
    let registrations = collected.iter().map(ScriptHooks::registrations).collect();
    let (table, dispatch) = assemble(generation, collected);
    Ok(Loaded {
        table,
        dispatch,
        registrations,
    })
}

/// A [`Setup`] that loads `scripts` ([`load_scripts`]) on the hook thread.
///
/// The receiver gets the set's [`HookTable`] once the start succeeded; a
/// load error fails [`crate::hook::HookHost::start`] with the script, line
/// and message.
pub fn setup(
    generation: Generation,
    scripts: Vec<ScriptText>,
) -> (Setup, mpsc::Receiver<Arc<HookTable>>) {
    let (tx, rx) = mpsc::channel();
    let setup: Setup = Box::new(move |lua| {
        let loaded = load_scripts(lua, generation, &scripts).map_err(mlua::Error::external)?;
        let _ = tx.send(Arc::new(loaded.table));
        Ok(Box::new(loaded.dispatch))
    });
    (setup, rx)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use teapot_core::flow::connection::Scheme;
    use teapot_core::flow::{
        Annotations, ConnectionFacts, Destination, FlowId, FlowState, Headers, HttpVersion, Origin,
        Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
    };

    use super::*;
    use crate::Limits;
    use crate::handoff::{HookOutcome, HookReply, OpId};
    use crate::hook::{HookHost, StartError};

    /// Only a hang guard (WORKER rule 11).
    const HANG_GUARD: Duration = Duration::from_secs(30);

    fn timing() -> Timing {
        serde_json::from_str(
            r#"{"start":"2026-11-20T10:00:00Z","headers_done":null,"body_done":null}"#,
        )
        .expect("timing")
    }

    fn snapshot(method: &str, host: &str, path: &str, status: Option<u16>) -> FlowSnapshot {
        let headers: Headers = std::iter::once(("Host", host)).collect();
        let request = Request {
            line: Some(RequestLine {
                method: method.into(),
                target: path.into(),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(),
        };
        let response = status.map(|status| Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status,
                reason: "x".into(),
            }),
            headers: std::iter::once(("Content-Type", "application/json")).collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(),
        });
        FlowSnapshot {
            flow: Flow {
                http_version: None,
                h2_stream: None,
                id: FlowId(1),
                state: FlowState::Complete,
                origin: Origin::Proxy,
                parent: None,
                provenance: Provenance::Relayed,
                destination: Some(Destination {
                    scheme: Scheme::Https,
                    host: host.to_owned(),
                    port: 443,
                }),
                connection: ConnectionFacts::default(),
                request,
                request_sent: None,
                response,
                response_sent: None,
                tunnel: None,
                websocket: None,
                error: None,
                annotations: Annotations::default(),
            },
            request_body: BodyState::None,
            response_body: BodyState::Buffered {
                decoded: br#"{"debug":true}"#.to_vec(),
                raw: None,
            },
            in_scope: true,
        }
    }

    fn load(scripts: &[(&str, &str)]) -> (Lua, Result<Loaded, ScriptError>) {
        let lua = Lua::new();
        let scripts: Vec<ScriptText> = scripts
            .iter()
            .map(|(n, s)| ScriptText::new(*n, *s))
            .collect();
        let loaded = load_scripts(&lua, Generation(1), &scripts);
        (lua, loaded)
    }

    fn call_of(plan: HookPlan) -> HookCall {
        HookCall {
            op: OpId(1),
            generation: plan.generation,
            event: plan.event,
            hooks: plan.hooks,
            flow: plan.flow,
            reply: Box::new(|_| {}),
        }
    }

    #[test]
    fn a_bad_filter_fails_the_load_with_the_filters_own_error() {
        let source = "local t = require('teapot')\n\nt.on('request', { filter = 'method:post hots:example.com' }, function(flow) end)\n";
        let (_lua, loaded) = load(&[("orders", source)]);
        let err = loaded.expect_err("bad filter");
        assert_eq!(err.script, "orders");
        assert_eq!(err.kind, ErrorKind::Load);
        assert_eq!(err.line, Some(3), "the line of the t.on call");
        // The filter's own error: the message, the token under a caret, the
        // nearest field.
        assert!(err.message.contains("bad filter"), "{}", err.message);
        assert!(
            err.message.contains("unknown field `hots`"),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains("1 | method:post hots:example.com\n  |             ^^^^"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("did you mean `host`?"),
            "{}",
            err.message
        );
        // And a bad value of a known field.
        let (_lua, loaded) = load(&[(
            "s",
            "require('teapot').on('response', { filter = 'status:abc' }, function() end)",
        )]);
        let err = loaded.expect_err("bad value");
        assert!(err.message.contains("`abc`"), "{}", err.message);
        assert_eq!(err.line, Some(1));
    }

    #[test]
    fn the_load_error_fails_the_host_start_with_script_line_and_message() {
        let (setup, tables) = setup(
            Generation(1),
            vec![ScriptText::new(
                "orders",
                "local t = require('teapot')\nt.on('request', { filter = 'hots:x' }, function() end)",
            )],
        );
        let err = HookHost::start(&Limits::default(), setup).expect_err("load fails");
        let StartError::Setup(message) = err else {
            panic!("{err}");
        };
        assert!(message.starts_with("orders:2: "), "{message}");
        assert!(message.contains("did you mean `host`?"), "{message}");
        assert!(tables.try_recv().is_err(), "no table for a failed load");
    }

    #[test]
    fn an_unknown_event_fails_the_load_and_lists_the_valid_names() {
        let (_lua, loaded) = load(&[(
            "typo",
            "local t = require('teapot')\nt.on('reqeust', function(flow) end)",
        )]);
        let err = loaded.expect_err("unknown event");
        assert_eq!((err.kind, err.line), (ErrorKind::Load, Some(2)));
        assert!(
            err.message.contains("unknown event `reqeust`"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("Did you mean `request`?"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains(
                "request_headers, request, response_headers, response, websocket_message, flow_error, tls_connect, start, stop"
            ),
            "{}",
            err.message
        );
        // Every listed name is accepted, including those later bones deliver.
        let all = HookEvent::ALL
            .map(|e| format!("t.on('{e}', function() end)"))
            .join("\n");
        let (_lua, loaded) = load(&[("all", &format!("local t = require('teapot')\n{all}"))]);
        let loaded = loaded.expect("every event loads");
        assert_eq!(loaded.table.len(), HookEvent::ALL.len());
        let events: Vec<HookEvent> = loaded.registrations[0]
            .hooks
            .iter()
            .map(|h| h.event)
            .collect();
        assert_eq!(events, HookEvent::ALL);
    }

    #[test]
    fn bad_arguments_fail_the_load() {
        for (source, wants) in [
            ("t.on(42, function() end)", "needs an event name"),
            ("t.on('request')", "needs a function"),
            ("t.on('request', { filter = 'x' })", "needs a function"),
            (
                "t.on('request', { filtr = 'x' }, function() end)",
                "Did you mean `filter`?",
            ),
            (
                "t.on('request', { filter = 3 }, function() end)",
                "must be a string",
            ),
            (
                "t.on('start', { filter = 'x' }, function() end)",
                "takes no filter",
            ),
        ] {
            let (_lua, loaded) = load(&[("s", &format!("local t = require('teapot')\n{source}"))]);
            let err = loaded.expect_err(source);
            assert_eq!((err.kind, err.line), (ErrorKind::Load, Some(2)), "{source}");
            assert!(err.message.contains(wants), "{source}: {}", err.message);
        }
    }

    #[test]
    fn t_on_outside_a_load_raises() {
        let (lua, loaded) = load(&[(
            "late",
            "local t = require('teapot')\nt.on('request', function() t.on('response', function() end) end)",
        )]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        let [error] = change.failed.as_slice() else {
            panic!("t.on in a hook raises: {change:?}");
        };
        assert_eq!(error.script, "late");
        assert!(error.message.contains(NOT_LOADING), "{}", error.message);
    }

    #[test]
    fn filters_are_evaluated_in_rust_on_the_snapshot() {
        let source = r#"
            local t = require("teapot")
            t.on("request", { filter = "in:scope method:post" }, function() end)
            t.on("response", { filter = "type:json body:debug" }, function() end)
            t.on("request", function() end)
            t.on("start", function() end)
        "#;
        let (_lua, loaded) = load(&[("a", source)]);
        let table = loaded.expect("loads").table;
        let post = snapshot("POST", "a.test", "/v1", Some(200));
        let get = snapshot("GET", "a.test", "/v1", Some(200));
        let at = |hook| HookRef { script: 0, hook };
        assert_eq!(
            table.matching(HookEvent::Request, Some(&post)),
            [at(0), at(2)]
        );
        assert_eq!(table.matching(HookEvent::Request, Some(&get)), [at(2)]);
        let mut out = post.clone();
        out.in_scope = false;
        assert_eq!(table.matching(HookEvent::Request, Some(&out)), [at(2)]);
        assert_eq!(table.matching(HookEvent::Response, Some(&post)), [at(1)]);
        let mut streamed = post;
        streamed.response_body = BodyState::Streamed;
        assert_eq!(table.matching(HookEvent::Response, Some(&streamed)), []);
        assert_eq!(table.matching(HookEvent::Start, None), [at(3)]);
        assert!(!table.wants(HookEvent::Stop));
        assert!(table.plan(HookEvent::Stop, None).is_none());
    }

    #[test]
    fn a_flow_that_matches_no_hook_causes_zero_handoffs() {
        let source = r#"
            local t = require("teapot")
            t.on("request", { filter = "host:api.example.com method:post" }, function(flow) end)
        "#;
        let (setup, tables) = setup(Generation(1), vec![ScriptText::new("api", source)]);
        let host = HookHost::start(&Limits::default(), setup).expect("start");
        let table = tables.recv_timeout(HANG_GUARD).expect("table");
        // The engine's side of a call, as the stage does it: plan, and send
        // only a plan.
        let send = |snap: FlowSnapshot, event: HookEvent| -> Option<HookReply> {
            let plan = table.plan(event, Some(snap))?;
            let (tx, rx) = mpsc::channel();
            let call = HookCall {
                reply: Box::new(move |r| {
                    let _ = tx.send(r);
                }),
                ..call_of(plan)
            };
            host.try_call(call).expect("queued");
            Some(rx.recv_timeout(HANG_GUARD).expect("answered"))
        };
        for i in 0..1_000 {
            let host_name = if i % 2 == 0 {
                "other.test"
            } else {
                "api.example.com"
            };
            let method = if i % 2 == 0 { "POST" } else { "GET" };
            assert!(send(snapshot(method, host_name, "/", None), HookEvent::Request).is_none());
            // No hook for this event at all.
            assert!(
                send(
                    snapshot("POST", "api.example.com", "/", Some(200)),
                    HookEvent::Response
                )
                .is_none()
            );
        }
        assert_eq!(table.handoffs(), 0);
        assert_eq!(table.calls_run(), 0, "nothing reached the hook thread");
        // A matching flow crosses exactly once.
        let reply = send(
            snapshot("POST", "api.example.com", "/", None),
            HookEvent::Request,
        )
        .expect("matches");
        assert_eq!(reply.outcome, HookOutcome::Done(FlowChange::default()));
        assert_eq!((table.handoffs(), table.calls_run()), (1, 1));
        drop(host);
    }

    #[test]
    fn several_hooks_on_one_event_run_in_load_order_on_one_flow_object() {
        // Two scripts; the first registers two request hooks around a
        // response hook. Each hook records its name and checks that it got
        // the very object the previous hook got (the edits are recorded on
        // that object, bn-1plx).
        let first = r#"
            local t = require("teapot")
            order, seen = {}, nil
            local function visit(name)
              return function(flow)
                if seen ~= nil then assert(rawequal(seen, flow), name .. " got a new object") end
                seen = flow
                order[#order + 1] = name .. ":" .. flow.request.method
              end
            end
            t.on("request", visit("a1"))
            t.on("response", visit("never"))
            t.on("request", { filter = "method:post" }, visit("a2"))
            visit_b = visit
        "#;
        let second = r#"
            local t = require("teapot")
            t.on("request", { filter = "host:a.test" }, visit_b("b1"))
            t.on("request", { filter = "host:nope.test" }, visit_b("b2"))
        "#;
        let (lua, loaded) = load(&[("a", first), ("b", second)]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("POST", "a.test", "/", None)),
            )
            .expect("matches");
        assert_eq!(
            plan.hooks,
            [
                HookRef { script: 0, hook: 0 },
                HookRef { script: 0, hook: 2 },
                HookRef { script: 1, hook: 0 },
            ]
        );
        loaded.dispatch.run(&lua, call_of(plan)).expect("runs");
        let order: Vec<String> = lua.load("return order").eval().expect("order");
        assert_eq!(order, ["a1:POST", "a2:POST", "b1:POST"]);
    }

    #[test]
    fn an_erroring_hook_is_named_and_the_later_scripts_run_on() {
        // bn-9lfc: `b` raises an ordinary error; `c` still runs. The change
        // names `b` (with its line) in `failed`.
        let (lua, loaded) = load(&[
            (
                "a",
                "local t = require('teapot')\nran = {}\nt.on('request', function() ran[#ran+1] = 'a' end)",
            ),
            (
                "b",
                "local t = require('teapot')\nt.on('request', function()\n  error('boom')\nend)",
            ),
            (
                "c",
                "local t = require('teapot')\nt.on('request', function() ran[#ran+1] = 'c' end)",
            ),
        ]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        let [error] = change.failed.as_slice() else {
            panic!("one failed script: {:?}", change.failed);
        };
        assert_eq!((error.script.as_str(), error.line), ("b", Some(3)));
        assert_eq!(error.kind, ErrorKind::Runtime);
        let ran: Vec<String> = lua.load("return ran").eval().expect("ran");
        assert_eq!(ran, ["a", "c"]);
        // Nothing was edited: the request is not handed over (byte-identical).
        assert!(change.request.is_none() && change.tags.is_empty());
    }

    #[test]
    fn a_failing_hooks_partial_edits_are_gone_and_the_others_stay() {
        // bn-9lfc: `a` edits, `b` edits then raises, `c` edits and reads
        // what `a` set. Only `b`'s edits (header, tag, note, action) go.
        let a = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-A', '1')\n  flow:tag('a')\nend)";
        let b = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-B', '1')\n  flow.request.headers:set('X-A', 'clobbered')\n  flow:tag('b')\n  flow.note = 'b'\n  flow:drop()\n  error('late')\nend)";
        let c = "local t = require('teapot')\nt.on('request', function(flow)\n  seen_b = flow.request.headers:get('X-B')\n  flow.request.headers:set('X-C', flow.request.headers:get('X-A'))\n  flow:tag('c')\nend)";
        let (lua, loaded) = load(&[("a", a), ("b", b), ("c", c)]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        assert_eq!(change.failed.len(), 1);
        assert_eq!(change.failed[0].script, "b");
        let request = change.request.expect("an edited request").request;
        assert_eq!(request.headers.get(b"x-a"), Some(&b"1"[..]));
        assert_eq!(request.headers.get(b"x-b"), None);
        assert_eq!(request.headers.get(b"x-c"), Some(&b"1"[..]));
        assert_eq!(change.tags, ["a", "c"]);
        assert_eq!((change.note, change.action), (None, None));
        let seen: Option<String> = lua.load("return seen_b").eval().expect("seen");
        assert_eq!(seen, None, "c does not see b's edit");
    }

    #[test]
    fn a_script_that_failed_runs_no_more_hooks_in_the_call() {
        // bn-9lfc: one error per script per call.
        let a = "local t = require('teapot')\nn = 0\nt.on('request', function() n = n + 1; error('x') end)\nt.on('request', function() n = n + 10 end)";
        let (lua, loaded) = load(&[("a", a)]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        assert_eq!(change.failed.len(), 1);
        let n: i64 = lua.load("return n").eval().expect("n");
        assert_eq!(n, 1);
    }

    #[test]
    fn a_limit_failure_still_ends_the_call_after_an_earlier_error() {
        // bn-9lfc: `a` raises (goes on), `b` spins out the budget (ends the
        // call, blamed on `b`), `c` never runs. `a`'s failure travels in
        // `partial`.
        let a = "local t = require('teapot')\nt.on('request', function() error('x') end)";
        let b = "local t = require('teapot')\nt.on('request', function(flow)\n  flow:tag('b')\n  while true do end\nend)";
        let c = "local t = require('teapot')\nt.on('request', function(flow) flow:tag('c') end)";
        let (setup, tables) = setup(
            Generation(1),
            vec![
                ScriptText::new("a", a),
                ScriptText::new("b", b),
                ScriptText::new("c", c),
            ],
        );
        let limits = Limits {
            hook_instructions: 50_000,
            ..Limits::default()
        };
        let host = HookHost::start(&limits, setup).expect("start");
        let table = tables.recv_timeout(HANG_GUARD).expect("table");
        let plan = table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let (tx, rx) = mpsc::channel();
        host.try_call(HookCall {
            reply: Box::new(move |r| {
                let _ = tx.send(r);
            }),
            ..call_of(plan)
        })
        .expect("queued");
        let reply = rx.recv_timeout(HANG_GUARD).expect("answered");
        let HookOutcome::Failed { error, partial } = reply.outcome else {
            panic!("expected a failure: {:?}", reply.outcome);
        };
        assert_eq!(
            (error.script.as_str(), error.kind),
            ("b", ErrorKind::InstructionLimit)
        );
        assert!(partial.tags.is_empty(), "b's edits and c are not in it");
        assert_eq!(partial.failed.len(), 1);
        assert_eq!(partial.failed[0].script, "a");
        host.stop();
    }

    #[test]
    fn the_second_hook_sees_the_first_ones_edit_and_the_reply_carries_both() {
        // bn-39op (from bn-2430): two hooks on one event; the second reads
        // the header the first set, and the change holds both edits.
        let first = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-One', '1')\nend)";
        let second = "local t = require('teapot')\nt.on('request', function(flow)\n  local one = flow.request.headers:get('X-One')\n  flow.request.headers:set('X-Two', one .. '+2')\n  flow:tag('two')\nend)";
        let (lua, loaded) = load(&[("a", first), ("b", second)]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("runs");
        let request = change.request.expect("an edited request").request;
        assert_eq!(request.headers.get(b"x-one"), Some(&b"1"[..]));
        assert_eq!(request.headers.get(b"x-two"), Some(&b"1+2"[..]));
        assert_eq!(change.tags, ["two"]);
        assert_eq!(change.action_by, None, "no action");
    }

    #[test]
    fn the_hook_that_spent_the_budget_is_blamed_not_the_next() {
        // bn-39op (from bn-16am): `a` catches the limit error and returns;
        // the call's budget is spent, so `a` fails, and `b` never runs.
        let a = "local t = require('teapot')\nt.on('request', function(flow)\n  flow:tag('a')\n  pcall(function() while true do end end)\nend)";
        let b = "local t = require('teapot')\nt.on('request', function(flow) flow:tag('b') end)";
        let (setup, tables) = setup(
            Generation(1),
            vec![ScriptText::new("a", a), ScriptText::new("b", b)],
        );
        let limits = Limits {
            hook_instructions: 50_000,
            ..Limits::default()
        };
        let host = HookHost::start(&limits, setup).expect("start");
        let table = tables.recv_timeout(HANG_GUARD).expect("table");
        let plan = table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let (tx, rx) = mpsc::channel();
        host.try_call(HookCall {
            reply: Box::new(move |r| {
                let _ = tx.send(r);
            }),
            ..call_of(plan)
        })
        .expect("queued");
        let reply = rx.recv_timeout(HANG_GUARD).expect("answered");
        let HookOutcome::Failed { error, partial } = reply.outcome else {
            panic!("expected a failure: {:?}", reply.outcome);
        };
        assert_eq!(
            (error.script.as_str(), error.kind),
            ("a", ErrorKind::InstructionLimit)
        );
        assert!(
            partial.tags.is_empty(),
            "a's own edits are not kept: {partial:?}"
        );
        host.stop();
    }

    #[test]
    fn a_failure_keeps_the_edits_of_the_hooks_before_it() {
        let (lua, loaded) = load(&[
            (
                "a",
                "local t = require('teapot')\nt.on('request', function(flow) flow:tag('a') flow.request.headers:set('X-A', '1') end)",
            ),
            (
                "b",
                "local t = require('teapot')\nt.on('request', function(flow)\n  flow:tag('b')\n  error('boom')\nend)",
            ),
        ]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        assert_eq!(change.failed[0].script, "b");
        assert_eq!(change.tags, ["a"], "b's own tag is not kept");
        let request = change.request.expect("a's edit").request;
        assert_eq!(request.headers.get(b"x-a"), Some(&b"1"[..]));
    }

    #[test]
    fn the_change_names_the_hook_that_set_the_action_and_its_line() {
        let (lua, loaded) = load(&[
            (
                "a",
                "local t = require('teapot')\nt.on('request', function(flow) flow:tag('a') end)",
            ),
            (
                "dropper",
                "local t = require('teapot')\n\nt.on('request', function(flow) flow:drop() end)",
            ),
            (
                "c",
                "local t = require('teapot')\nt.on('request', function(flow) flow:tag('c') end)",
            ),
        ]);
        let mut loaded = loaded.expect("loads");
        let plan = loaded
            .table
            .plan(
                HookEvent::Request,
                Some(snapshot("GET", "a.test", "/", None)),
            )
            .expect("matches");
        let change = loaded.dispatch.run(&lua, call_of(plan)).expect("runs");
        let by = change.action_by.expect("named");
        assert_eq!(by, HookRef { script: 1, hook: 0 });
        // bn-a8jf: and by name, for a call that ran in a newer set.
        assert_eq!(change.action_script.as_deref(), Some("dropper"));
        assert_eq!(loaded.table.line(by), Some(3), "the t.on line");
        assert_eq!(change.tags, ["a", "c"]);
    }

    #[test]
    fn noise_terms_in_a_hook_filter_read_the_snapshots_class() {
        let (_lua, loaded) = load(&[(
            "n",
            "local t = require('teapot')\nt.on('request', { filter = 'is:noise' }, function() end)\nt.on('response', { filter = 'noise:telemetry' }, function() end)",
        )]);
        let loaded = loaded.expect("loads");
        let quiet = snapshot("GET", "a.test", "/", Some(200));
        assert!(
            loaded
                .table
                .plan(HookEvent::Request, Some(quiet.clone()))
                .is_none()
        );
        assert!(
            loaded
                .table
                .plan(HookEvent::Response, Some(quiet.clone()))
                .is_none()
        );
        let mut noisy = quiet;
        noisy.flow.annotations.noise = teapot_core::noise::NoiseClass::Telemetry;
        assert!(
            loaded
                .table
                .plan(HookEvent::Request, Some(noisy.clone()))
                .is_some()
        );
        assert!(
            loaded
                .table
                .plan(HookEvent::Response, Some(noisy))
                .is_some()
        );
    }

    #[test]
    fn registrations_are_recorded_per_role() {
        for role in [Role::Hook, Role::Check, Role::Lint] {
            let lua = Lua::new();
            let t = crate::api::module(&lua, role).expect("module");
            lua.globals().set("t", t).expect("t");
            begin(&lua, "s");
            lua.load("t.on('request', { filter = 'host:x' }, function() end)\nt.on('start', function() end)")
                .exec()
                .expect("loads");
            let hooks = finish(&lua).expect("collected");
            assert_eq!(hooks.name, "s");
            let regs = hooks.registrations().hooks;
            assert_eq!(
                regs,
                [
                    HookReg {
                        event: HookEvent::Request,
                        filter: Some("host:x".to_owned()),
                        line: Some(1)
                    },
                    HookReg {
                        event: HookEvent::Start,
                        filter: None,
                        line: Some(2)
                    },
                ]
            );
            let callable: Vec<bool> = hooks.hooks.iter().map(|h| h.function.is_some()).collect();
            let wants = match role {
                Role::Hook => [true, true],
                Role::Check => [false, true],
                Role::Lint => [false, false],
            };
            assert_eq!(callable, wants, "{role:?}");
            assert!(finish(&lua).is_none());
        }
    }

    #[test]
    fn the_table_is_shareable_and_has_a_reference_row() {
        const fn shareable<T: Send + Sync>() {}
        shareable::<HookTable>();
        assert!(
            crate::api::reference::REFERENCE
                .iter()
                .any(|e| e.name == "t.on")
        );
    }

    fn request_plans(table: &HookTable, n: usize) -> Vec<HookPlan> {
        (0..n)
            .map(|_| {
                table
                    .plan(
                        HookEvent::Request,
                        Some(snapshot("GET", "a.test", "/", None)),
                    )
                    .expect("matches")
            })
            .collect()
    }

    #[test]
    fn a_script_switched_off_after_the_plan_is_skipped_whole_and_the_others_run() {
        // bn-2eis: `a` has two hooks; both are skipped, `b` still runs and
        // its edit goes out.
        let a = "local t = require('teapot')\nn = 0\nt.on('request', function() n = n + 1 end)\nt.on('request', function() n = n + 10 end)";
        let b = "local t = require('teapot')\nt.on('request', function(flow) flow:tag('b') end)";
        let (lua, loaded) = load(&[("a", a), ("b", b)]);
        let mut loaded = loaded.expect("loads");
        let [planned] = request_plans(&loaded.table, 1).try_into().expect("one");
        assert_eq!(planned.hooks.len(), 3);
        assert!(loaded.table.switch_off("a"));
        assert!(!loaded.table.switch_off("nope"));
        let change = loaded.dispatch.run(&lua, call_of(planned)).expect("runs");
        assert_eq!(change.skipped, ["a"]);
        assert_eq!(change.tags, ["b"]);
        assert_eq!(change.failed, Vec::new());
        let n: i64 = lua.load("return n").eval().expect("n");
        assert_eq!(n, 0, "no hook of the skipped script ran");
        // A call in which every script is off runs nothing and changes
        // nothing.
        assert!(loaded.table.switch_off("b"));
        let [planned] = request_plans(&loaded.table, 1).try_into().expect("one");
        let change = loaded.dispatch.run(&lua, call_of(planned)).expect("runs");
        assert_eq!(change.skipped, ["a", "b"]);
        assert!(change.is_empty(), "{change:?}");
    }

    #[test]
    fn the_hook_thread_turns_a_script_off_at_the_threshold_before_the_next_queued_call() {
        // bn-2eis: 8 calls planned before any ran (a full queue); the
        // threshold is 3: exactly 3 errors, then the script is skipped and
        // its neighbour runs on every call.
        let a = "local t = require('teapot')\nt.on('request', function() error('boom') end)";
        let b = "local t = require('teapot')\nseen = 0\nt.on('request', function() seen = seen + 1 end)";
        let (lua, loaded) = load(&[("a", a), ("b", b)]);
        let mut loaded = loaded.expect("loads");
        loaded.table.arm(3);
        let plans = request_plans(&loaded.table, 8);
        let mut errors = 0;
        let mut skips = 0;
        for plan in plans {
            let change = loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
            errors += change.failed.len();
            skips += usize::from(change.skipped == ["a"]);
        }
        assert_eq!((errors, skips), (3, 5));
        assert!(loaded.table.is_switched_off("a"));
        assert!(!loaded.table.is_switched_off("b"));
        assert_eq!(loaded.table.failures_in_a_row("a"), Some(3));
        assert_eq!(loaded.table.failures_in_a_row("b"), Some(0));
        let seen: i64 = lua.load("return seen").eval().expect("seen");
        assert_eq!(seen, 8);
    }

    #[test]
    fn a_clean_call_restarts_the_run_and_a_charge_counts_in_it() {
        let a = "local t = require('teapot')\nfail = true\nt.on('request', function() if fail then error('x') end end)";
        let (lua, loaded) = load(&[("a", a)]);
        let mut loaded = loaded.expect("loads");
        loaded.table.arm(3);
        for plan in request_plans(&loaded.table, 2) {
            loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        }
        assert_eq!(loaded.table.failures_in_a_row("a"), Some(2));
        lua.load("fail = false").exec().expect("set");
        for plan in request_plans(&loaded.table, 1) {
            loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        }
        assert_eq!(loaded.table.failures_in_a_row("a"), Some(0));
        // Two timeouts the engine blames, then a third: off.
        assert!(!loaded.table.charge("a"));
        assert!(!loaded.table.charge("a"));
        assert!(loaded.table.charge("a"));
        assert!(loaded.table.is_switched_off("a"));
        assert!(!loaded.table.charge("a"), "turned off once");
        // A reload's table turns everything on again.
        loaded.table.switch_all_on();
        assert!(!loaded.table.is_switched_off("a"));
        assert_eq!(loaded.table.failures_in_a_row("a"), Some(0));
    }

    #[test]
    fn an_unarmed_table_never_turns_a_script_off_and_arming_catches_up() {
        let a = "local t = require('teapot')\nt.on('request', function() error('boom') end)";
        let (lua, loaded) = load(&[("a", a)]);
        let mut loaded = loaded.expect("loads");
        for plan in request_plans(&loaded.table, 4) {
            loaded.dispatch.run(&lua, call_of(plan)).expect("goes on");
        }
        assert!(!loaded.table.is_switched_off("a"));
        loaded.table.arm(4);
        assert!(loaded.table.is_switched_off("a"));
    }

    #[test]
    fn a_kept_script_inherits_its_switch_and_a_new_revision_does_not() {
        let quiet = "local t = require('teapot')\nt.on('request', function() end)";
        let (_lua, old) = load(&[("a", quiet), ("b", quiet)]);
        let old = old.expect("loads");
        old.table.arm(7);
        old.table.switch_off("a");
        old.table.switch_off("b");
        let (_lua, new) = load(&[("b", quiet), ("a", quiet)]);
        let new = new.expect("loads");
        new.table.inherit(&old.table, |name| name == "a");
        assert!(new.table.is_switched_off("a"));
        assert!(!new.table.is_switched_off("b"));
        assert_eq!(
            new.table.switches.after.load(Ordering::Relaxed),
            7,
            "armed as the old one"
        );
    }

    // ---- bn-2476: hook filters answered from the request head ------------------

    const FILTERS: &[Option<&str>] = &[
        None,
        Some("host:nope.test"),
        Some("host:app.test"),
        Some("method:post"),
        Some("path:/admin*"),
        Some("host:nope.test or in:scope"),
        Some("host:nope.test body:secret"),
        Some("not host:app.test"),
        Some("req.header:x-a"),
        Some("is:noise"),
        Some("body:secret"),
        Some("port:8443 or method:get"),
    ];

    fn hooks_script(filters: &[Option<&str>], event: &str) -> String {
        use std::fmt::Write as _;
        let mut s = String::from("local t = require('teapot')\n");
        for f in filters {
            let options = f.map_or_else(String::new, |f| format!("{{ filter = '{f}' }}, "));
            let _ = writeln!(s, "t.on('{event}', {options}function(flow) end)");
        }
        s
    }

    #[test]
    fn five_unmatched_host_filters_are_answered_from_the_head() {
        let five = [Some("host:nope.test"); 5];
        let (_lua, loaded) = load(&[("five", &hooks_script(&five, "request"))]);
        let table = loaded.expect("load").table;
        let snap = snapshot("GET", "app.test", "/a", None);
        let (req, dest) = (&snap.flow.request, snap.flow.destination.as_ref());
        assert!(!table.may_match_request_head(HookEvent::Request, req, dest));
        assert_eq!(table.matching(HookEvent::Request, Some(&snap)), vec![]);
        // No hook of the event at all: false too; a response event is never
        // answered from a request head.
        assert!(!table.may_match_request_head(HookEvent::RequestHeaders, req, dest));
        assert!(!table.may_match_request_head(HookEvent::Response, req, dest));
        let (_lua, loaded) = load(&[("r", &hooks_script(&[Some("status:500")], "response"))]);
        let table = loaded.expect("load").table;
        assert!(table.may_match_request_head(HookEvent::Response, req, dest));
        // One hook the head cannot decide: the full path.
        let (_lua, loaded) = load(&[(
            "mixed",
            &hooks_script(&[Some("host:nope.test"), Some("in:scope")], "request"),
        )]);
        let table = loaded.expect("load").table;
        assert!(table.may_match_request_head(HookEvent::Request, req, dest));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        /// bn-2476: for generated hooks and requests, "the head says no" means
        /// the full evaluation on the snapshot matches no hook, whatever the
        /// snapshot's scope flag, noise class and body say.
        #[test]
        fn the_head_says_no_only_when_no_hook_matches(
            picks in proptest::collection::vec(0..FILTERS.len(), 1..6),
            method in proptest::sample::select(vec!["GET", "POST"]),
            host in proptest::sample::select(vec!["app.test", "nope.test", "x.test"]),
            path in proptest::sample::select(vec!["/a", "/admin/x", "/"]),
            in_scope: bool,
            noisy: bool,
            body in proptest::sample::select(vec![None, Some("secret"), Some("plain")]),
            headers_event: bool,
        ) {
            let filters: Vec<Option<&str>> = picks.iter().map(|&i| FILTERS[i]).collect();
            let (event, name) = if headers_event {
                (HookEvent::RequestHeaders, "request_headers")
            } else {
                (HookEvent::Request, "request")
            };
            let (_lua, loaded) = load(&[("gen", &hooks_script(&filters, name))]);
            let table = loaded.expect("load").table;
            let mut snap = snapshot(method, host, path, None);
            snap.in_scope = in_scope;
            if noisy {
                snap.flow.annotations.noise = teapot_core::noise::NoiseClass::Static;
            }
            snap.request_body = body.map_or(BodyState::None, |b| BodyState::Buffered {
                decoded: b.as_bytes().to_vec(),
                raw: None,
            });
            let may = table.may_match_request_head(
                event,
                &snap.flow.request,
                snap.flow.destination.as_ref(),
            );
            let matched = table.matching(event, Some(&snap));
            if !may {
                proptest::prop_assert!(matched.is_empty(), "{:?} matched {:?}", filters, matched);
            }
        }
    }
}
