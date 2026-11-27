//! Intercept (plan 3.1, 6.5, 12): pause, edit, resume and drop, by filter, for
//! requests and responses, as the pipeline's `StageSlot::Intercept` stage.
//!
//! Streamed messages are not paused and the flow says so.
//!
//! # The pieces
//!
//! - [`Intercept`]: the engine's handle (`EngineCtx::intercept`): the rules
//!   in force (from `[intercept]` in `config.toml`,
//!   `teapot_store::config::intercept`), the queue, and the scope edits are
//!   checked against. `teapot intercept` (bn-2bn) saves `config.toml` and
//!   calls [`Intercept::replace`]; the next body phase of every flow reads
//!   the new rules.
//! - [`stage::InterceptStage`]: the stage. After the rules (and Lua, M3),
//!   before the gate on a request; before session learning on a response. A
//!   rule that matches a buffered message tags the flow `intercept:<name>`
//!   and holds it.
//! - [`queue::InterceptQueue`]: the paused flows; resume (with or without
//!   an edit), drop, client disconnect, the timeout. Its module docs have the
//!   whole life of a paused flow and the table of decisions.
//!
//! # What a flow says
//!
//! | tag | when |
//! |---|---|
//! | `intercept:<rule>` | the rule paused it |
//! | [`EDITED_TAG`] | resumed with an edit (the provenance tags say content or destination) |
//! | [`DROPPED_TAG`] | dropped (state `error`) |
//! | [`STOPPED_TAG`] | paused when the engine stopped: the client got a `502` (state `error`); a paused response is forwarded unchanged and carries no tag |
//! | [`TIMED_OUT_TAG`] | its wait ran out and `on-timeout` decided |
//! | [`CLIENT_GONE_TAG`] | the client went away while it was paused (state `interrupted`) |
//! | [`SKIPPED_TAG`] | a rule matched its head but the body was streamed, so it was not paused (plan 12) |
//!
//! While paused, the stored flow's state is `intercepted` (so `flows delete`
//! refuses it, bn-pfv) and the bus carries an
//! [`crate::capture::bus::EventKind::Intercept`] event for each pause and
//! release.
//!
//! # Provenance and units (decided 2026-11-19)
//!
//! A flow resumed unchanged stays relayed. An edited request turns
//! originated through the pipeline's own edit detection, so the scope gate
//! and the pass gate check it at write time (out of scope: a local `403`, no
//! peer reached). A content edit draws no allocator unit; an edit that
//! changes the destination (an explicit one, or a new absolute target) is a new
//! request and draws one (`relay::http1`, from `FlowProvenance::spends_unit`).
//! The proxy loop admits an edited resume as `WorkKind::InterceptResume`.
//!
//! Owner: bn-1he.

pub mod queue;
pub mod stage;

use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use teapot_core::filter::eval::Matcher;
use teapot_core::flow::Destination;
use teapot_core::flow::connection::HostEdit;
use teapot_store::config::intercept::{Intercept as Section, OnTimeout};

use crate::capture::bus::EventBus;
use crate::clock::SharedClock;
use crate::gate::Refusal;
use crate::gate::scope::{ScopeSnapshot, check_intercept_edit};
use crate::pipeline::stage::LocalReply;
use crate::relay::local_reply::{self, Problem};
use queue::{HoldId, InterceptQueue, QueueError, RequestChange};

/// Tag on a flow resumed with an edit.
pub const EDITED_TAG: &str = "intercept-edited";
/// Tag on a changed intercepted request queued for forwarding upstream.
pub const REQUEST_EDITED_TAG: &str = "intercept-request-edited";
/// Tag on a dropped flow.
pub const DROPPED_TAG: &str = "intercept-dropped";
/// Tag on a request that was paused when the engine stopped (state `error`).
pub const STOPPED_TAG: &str = "intercept-stopped";
/// Tag on a flow whose wait ran out.
pub const TIMED_OUT_TAG: &str = "intercept-timed-out";
/// Tag on a flow whose client went away while it was paused.
pub const CLIENT_GONE_TAG: &str = "intercept-client-gone";
/// Tag on a flow a rule matched but whose body was streamed (not paused).
pub const SKIPPED_TAG: &str = "intercept-skipped";

/// The problem code of a dropped request's `502`.
pub const DROPPED_CODE: &str = "intercept-dropped";
/// The error text of a dropped flow.
pub const DROPPED_TEXT: &str = "dropped in the intercept queue";

/// The local reply a dropped request gets: `502`, nothing was sent.
#[must_use]
pub fn dropped_reply() -> LocalReply {
    local_reply::reply(
        502,
        "Bad Gateway",
        &Problem {
            code: DROPPED_CODE,
            message: "the request was dropped in teapot's intercept queue; nothing was sent",
            fix: None,
        },
    )
}

/// The problem code of the `502` a request paused at engine stop gets.
pub const STOPPED_CODE: &str = "intercept-stopped";
/// The error text of a request that was paused when the engine stopped.
pub const STOPPED_TEXT: &str = "teapot stopped; nothing was sent";

/// The local reply a request paused at engine stop gets: `502`, nothing was
/// sent (bn-1rux).
#[must_use]
pub fn stopped_reply() -> LocalReply {
    local_reply::reply(
        502,
        "Bad Gateway",
        &Problem {
            code: STOPPED_CODE,
            message: STOPPED_TEXT,
            fix: None,
        },
    )
}

/// The filter of a rule that has none (as `[[rules]]`).
pub const IMPLICIT_FILTER: &str = crate::rules::IMPLICIT_FILTER;

/// One intercept rule, compiled.
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    pub(crate) name: String,
    pub(crate) tag: String,
    pub(crate) matcher: Matcher,
}

/// The intercept settings of one `config.toml`, compiled.
#[derive(Debug, Clone, Default)]
pub struct InterceptSet {
    pub(crate) request: Vec<Compiled>,
    pub(crate) response: Vec<Compiled>,
    pub(crate) websocket: Vec<crate::websocket::intercept::CompiledRule>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) on_timeout: OnTimeout,
    pub(crate) websocket_timeout: Duration,
    pub(crate) websocket_queue_capacity: usize,
    pub(crate) websocket_message_retained_bytes: usize,
    pub(crate) websocket_connection_retained_bytes: usize,
    pub(crate) websocket_queue_retained_bytes: usize,
    section: Section,
}

/// A rule that does not compile (the file changed under the engine).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("intercept rule `{name}`: {message}")]
pub struct CompileError {
    /// The rule.
    pub name: String,
    /// What is wrong.
    pub message: String,
}

impl InterceptSet {
    /// Compiles `section` (checked when `config.toml` was read).
    ///
    /// # Errors
    ///
    /// [`CompileError`] for the first rule whose filter does not parse.
    pub fn compile(section: &Section) -> Result<Self, CompileError> {
        let mut set = Self {
            timeout: section.timeout_secs.map(Duration::from_secs),
            on_timeout: section.on_timeout,
            section: section.clone(),
            ..Self::default()
        };
        for rule in section.active_rules() {
            let filter = rule.filter.as_deref().unwrap_or(IMPLICIT_FILTER);
            let parsed = teapot_core::filter::parse(filter).map_err(|e| CompileError {
                name: rule.name.clone(),
                message: format!("filter: {e}"),
            })?;
            let compiled = Compiled {
                name: rule.name.clone(),
                tag: rule.tag(),
                matcher: Matcher::new(&parsed),
            };
            if rule.direction.requests() {
                set.request.push(compiled.clone());
            }
            if rule.direction.responses() {
                set.response.push(compiled);
            }
        }
        for rule in section.active_websocket_rules() {
            set.websocket.push(
                crate::websocket::intercept::CompiledRule::compile(rule).map_err(|message| {
                    CompileError {
                        name: rule.name.clone(),
                        message,
                    }
                })?,
            );
        }
        set.websocket_timeout = Duration::from_secs(section.websocket_timeout_secs);
        set.websocket_queue_capacity = section.websocket_queue_capacity;
        set.websocket_message_retained_bytes = section.websocket_message_retained_bytes;
        set.websocket_connection_retained_bytes = section.websocket_connection_retained_bytes;
        set.websocket_queue_retained_bytes = section.websocket_queue_retained_bytes;
        Ok(set)
    }

    /// The section it was compiled from.
    #[must_use]
    pub const fn section(&self) -> &Section {
        &self.section
    }

    /// True when some rule can pause something.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !self.request.is_empty() || !self.response.is_empty() || !self.websocket.is_empty()
    }
}

/// The engine's intercept handle (module docs). Cheap to clone; clones share
/// the rules and the queue.
#[derive(Clone)]
pub struct Intercept {
    set: Arc<RwLock<Arc<InterceptSet>>>,
    queue: InterceptQueue,
    scope: ScopeSnapshot,
    pub(crate) stop: Arc<OnceLock<crate::stop::StopController>>,
}

impl std::fmt::Debug for Intercept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Intercept")
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

impl Intercept {
    /// The handle over `set`, matching `in:scope` and checking edits against
    /// `scope` (the gate's snapshot), stamping holds with `clock` and
    /// publishing queue changes on `bus`.
    #[must_use]
    pub fn new(
        set: InterceptSet,
        scope: ScopeSnapshot,
        clock: SharedClock,
        bus: Option<EventBus>,
    ) -> Self {
        Self {
            set: Arc::new(RwLock::new(Arc::new(set))),
            queue: InterceptQueue::new(clock, bus),
            scope,
            stop: Arc::new(OnceLock::new()),
        }
    }

    /// Bind the engine's stop controller once before exposing this handle.
    /// Client-to-server edits fail closed until this binding exists.
    #[must_use]
    pub fn bind_stop(&self, stop: crate::stop::StopController) -> bool {
        self.stop.set(stop).is_ok()
    }

    /// Compiles `section` and builds the handle; a rule that does not
    /// compile is left out and logged (the file was checked when read).
    #[must_use]
    pub fn load(
        section: &Section,
        scope: ScopeSnapshot,
        clock: SharedClock,
        bus: Option<EventBus>,
    ) -> Self {
        let set = InterceptSet::compile(section).unwrap_or_else(|e| {
            tracing::warn!("{e}; no flow is intercepted");
            InterceptSet::default()
        });
        Self::new(set, scope, clock, bus)
    }

    /// The settings now. A phase keeps the `Arc` for its whole run.
    #[must_use]
    pub fn current(&self) -> Arc<InterceptSet> {
        Arc::clone(&self.set.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts `section` in force from the next body phase on (bn-2bn calls it
    /// after saving `config.toml`). Flows already paused stay paused.
    ///
    /// # Errors
    ///
    /// [`CompileError`]; the settings in force are unchanged.
    pub fn replace(&self, section: &Section) -> Result<(), CompileError> {
        let set = InterceptSet::compile(section)?;
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(set);
        Ok(())
    }

    /// The queue of paused flows.
    #[must_use]
    pub const fn queue(&self) -> &InterceptQueue {
        &self.queue
    }

    /// The scope it reads.
    #[must_use]
    pub const fn scope(&self) -> &ScopeSnapshot {
        &self.scope
    }

    /// The stage the listeners run (`pipeline::installed`).
    #[must_use]
    pub fn stage(&self) -> stage::InterceptStage {
        stage::InterceptStage::new(self.clone())
    }

    /// Checks an edit of paused request `id` against the scope without
    /// resuming it: what the gate will check when it is sent (spelling and
    /// scope; the pass check needs the resolved address and happens then).
    /// The TUI can offer to add the effective destination to scope
    /// (bn-317). The flow stays paused either way.
    ///
    /// # Errors
    ///
    /// [`CheckError::Queue`] when `id` is not a paused request,
    /// [`CheckError::Refused`] with a refusal suitable for queue diagnostics.
    pub fn check_edit(&self, id: HoldId, change: &RequestChange) -> Result<(), CheckError> {
        let held = self.queue.get(id).ok_or(QueueError::NotHeld(id))?;
        if held.snapshot.direction != queue::Direction::Request {
            return Err(CheckError::Queue(QueueError::WrongDirection {
                id,
                held: held.snapshot.direction,
                given: queue::Direction::Request,
            }));
        }
        let destination = change.destination.clone().unwrap_or_else(|| {
            Destination::edited(
                &held.snapshot.destination,
                &held.snapshot.request,
                &change.request,
                HostEdit::HeaderOnly,
            )
        });
        check_intercept_edit(
            &self.scope.current(),
            &change.request,
            &held.snapshot.facts,
            &destination,
        )
        .map_err(|r| CheckError::Refused(Box::new(r)))
    }
}

/// Why [`Intercept::check_edit`] said no.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CheckError {
    /// Not a paused request.
    #[error(transparent)]
    Queue(#[from] QueueError),
    /// The gate would refuse the edited request.
    #[error("{0}")]
    Refused(Box<Refusal>),
}
