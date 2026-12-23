//! The scope gate for originated traffic (plan 6.5, 9.5).
//!
//! An originated request (teapot's own: replay, `requests send`, crawl, scan,
//! a script; and a relayed request a rule, a session, a Lua hook or the
//! intercept editor changed) is written to no connection unless every wire
//! name, the destination and the path are in scope, in addition to the pass
//! gate. Relayed traffic is not scope-bound.
//!
//! # One check, beside the pass gate
//!
//! The check is part of [`Gate::permit_for`] (`super::pipeline`), the
//! request-level check every sender already goes through: the pipeline's
//! [`RequestGate`](crate::pipeline::gate::RequestGate) call on the final
//! request after every stage, and the HTTP/1 loop's second call just before
//! it opens or takes a pooled connection and writes. So a new sender (Lua
//! `t.http.send` in M3, scan in M5) cannot forget it, a pooled connection is
//! no way around it, and each redirect or retry, being a new request through
//! the same call, is checked again (bn-2gv follows redirects hop by hop).
//!
//! What it checks, in order ([`check_originated`]):
//!
//! 1. **Spelling** (lead decision 2026-11-20): a wire name written other than
//!    in canonical form by more than ASCII letter case (a trailing dot, a
//!    full-stop variant, a Unicode spelling) is refused with
//!    `name-not-canonical` on every destination, named or not (a raw send
//!    is the exception, "Raw sends" below). Scope judges
//!    the canonical name; a server may route the spelling as written to
//!    another virtual host, and for a pass destination that lists no names
//!    scope is the only name rule.
//! 2. **Scope** (`teapot_core::scope::Scope::check`): the destination and
//!    every wire name, with the scheme, the ports and the path. An empty
//!    scope refuses everything, still naming the host, so the fix is one
//!    step (decided 2026-11-19: scope is never filled silently).
//!
//! Both pass and scope must allow: for a pass destination that lists no
//! names, the scope match is the name rule for originated traffic (9.5); for
//! one that lists names, the pass's address check asks about every name as
//! well.
//!
//! # The refusal
//!
//! A [`Refusal`] with code `out-of-scope` ([`RefusalCode::OutOfScope`]),
//! naming the host and where it came from, and the exact
//! `teapot scope add <host>` as its fix. The proxy loop turns it into a local
//! `403` with the fix on its own line and keeps the flow, in state `error`,
//! with the refusal; a command turns it into exit 4 through
//! `CommandError::from(&refusal)`, whose JSON has `reason`, `fix` and a
//! `next` advice entry with the same command.
//!
//! # The snapshot
//!
//! [`ScopeSnapshot`] holds the scope as an `Arc` that a check takes once and
//! reads without a lock held. The engine loads `[[scope]]` into it at start;
//! `teapot scope add|remove|clear` (bn-3hf) saves `config.toml` and then
//! calls [`ScopeSnapshot::replace`] on `EngineCtx::scope`, which applies from
//! the next check on. A check already running finishes on the scope it took.
//!
//! # A change while a request waits (bn-1wv04)
//!
//! A request can wait after its check: for its host's turn, for a unit, for
//! its connection, for capture. Once `replace` has returned, no request that
//! has not started goes to a destination the new scope does not cover. Its
//! [`Permit`] keeps what the check passed ([`Scoped`]), and the same check
//! judges it again.
//!
//! **Started**, for a native request, is the moment of its last scope
//! decision ([`Permit::poll_start`]). It comes after every wait that precedes
//! the request's first byte, and the poll that writes that byte runs under
//! the same guard on the scope: `replace` waits for that one poll, or the
//! request is refused with nothing sent. While the connection takes no byte,
//! the next poll decides again. A connection is not a start, dialled or
//! pooled: one that is being made when the scope changes may finish, and the
//! request is not sent on it. Each transport has one place that decides, uses
//! the unit and writes:
//!
//! - HTTP/1, `crate::replay`: its one exchange, for every send of a command, a
//!   session, Lua, a job or a race, `--raw` too (`super::start`);
//! - HTTP/1, `crate::relay::http1`: its one upstream write, for a request a
//!   rule or the intercept edited and for one on a job's listener
//!   (`super::start`);
//! - HTTP/2, `crate::h2::upstream`: the connection's owner, where it opens a
//!   stream, for both of those. It flushes what is queued first, so the poll
//!   writes `HEADERS`, and decides again at each poll until the connection has
//!   taken a byte of them.
//!
//! An HTTP/2 request refused at a later poll has its `HEADERS` queued already,
//! and the header compression has moved on, so they cannot be taken back: the
//! owner ends the connection without writing them, and its other streams end
//! as with a lost connection. That is acceptable only because it is so rare:
//! every upstream HTTP/2 connection is over TLS, whose emptied buffer takes
//! bytes also while the socket takes none.
//!
//! What the connection took and the socket did not is started and goes out
//! when it can. So does an HTTP/1 race, whose members hold back only their last byte:
//! their first bytes are out. A race refused before that is refused whole.
//!
//! The connector asks too, before it resolves and before it dials or takes a
//! pooled connection, so that no look-up or dial is made for nothing.
//!
//! A request for the `impersonate` transport starts when its worker does. It
//! registers its cancel handle here and is then checked
//! ([`Permit::hold_scope`]). `replace` puts the scope in force and then judges
//! every registered one, so whichever comes first, one of the two sees the
//! new scope. It decides all of them before it wakes any
//! (`crate::stop::DispatchCancel`).
//!
//! A WebSocket message teapot injects toward the server starts the same way,
//! at its frame's first write (`crate::websocket::inject`, bn-168tn).
//!
//! What has started finishes. Relayed traffic is not scope-bound and keeps
//! nothing.
//!
//! # Lock order
//!
//! The scope slot comes first, then the browser gate's census, then the rest:
//! the gate's own locks and permits, the pass, a job's account, the
//! allocator's meter, a connection's records, the log. A poll under the slot's
//! guard ([`ScopeSnapshot::poll_allowed`]) may take each of those, and a census
//! that fails closes the gate there, with its listeners, cancellations and
//! wakers. So **whatever holds one of them never asks for the scope**, not
//! with `current()` either: `replace` waits for the guard, a new reader waits
//! behind `replace`, and the guard's holder would wait for that reader. Under
//! the guard, use the scope it holds, never `current()`: a debug build panics
//! when the thread that holds it asks.
//!
//! `replace` waits at most for the polls that hold the guard when it is
//! called: a nonblocking write each, and with a browser one census reading or
//! the close of its gate.
//!
//! # Raw sends
//!
//! A raw send (plan 6.2) writes bytes exactly as given, always originated.
//! [`Gate::permit_raw`] checks the destination the command names and every
//! name the bytes carry: every line that reads as a `Host` header and every
//! line that reads as a request line (its target's authority and path),
//! anywhere in the bytes, body included. When in doubt it is a name: a line
//! that only looks like a header is still checked. The permit it returns
//! names every one of them, so the pass's address check asks about each at
//! every address. Unlike other originated traffic, a raw send may write a
//! name in a non-canonical spelling (lead decision 2026-11-20): scope judges
//! the canonical name, the pass's own name rule still applies on
//! destinations that list names, and the replay client tags the flow
//! `host-noncanonical` (bn-2gv).
//!
//! # Seams
//!
//! - bn-3hf swaps the snapshot (`EngineCtx::scope`, [`ScopeSnapshot::replace`]).
//! - bn-2gv sends through [`Gate::permit_for`] with an originated
//!   [`FlowProvenance`](crate::pipeline::provenance::FlowProvenance), or
//!   [`Gate::permit_raw`] for `--raw`, once per hop, and maps a refusal with
//!   `CommandError::from`.
//! - bn-ppz: scope spends nothing; whether a unit is due is
//!   `FlowProvenance::spends_unit`.
//!
//! Owner: bn-1xl.

use std::cell::Cell;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
#[cfg(feature = "impersonate")]
use std::sync::{Mutex, MutexGuard, Weak};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::registry::{Advice, CommandError};
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Timing, WireBytes,
};
use teapot_core::names::extract::{Extraction, NameSource, extract_names};
use teapot_core::scope::entry::host_text;
use teapot_core::scope::matcher::{Reason, ScopeSource};
use teapot_core::scope::{OutOfScope, Scope};
use time::OffsetDateTime;

use super::decide::{Gate, Permit};
use super::refusal::{Refusal, RefusalCode};
use super::relay::Provenance;
use crate::pipeline::gate::GateQuery;
#[cfg(feature = "impersonate")]
use crate::stop::DispatchCancelHandle;

/// Most distinct `Host` values a raw send may carry. More is refused: each
/// is checked against every path the bytes carry.
pub const MAX_RAW_HOSTS: usize = 64;

/// Most distinct request lines a raw send may carry (pipelined requests).
pub const MAX_RAW_REQUEST_LINES: usize = 64;

/// The scope in force, shared by the gate and the engine context. Cheap to
/// clone; clones share the one slot.
#[derive(Clone, Default)]
pub struct ScopeSnapshot {
    slot: Arc<RwLock<Arc<Scope>>>,
    /// The requests [`Self::replace`] withdraws (module docs).
    #[cfg(feature = "impersonate")]
    waiting: Arc<Mutex<Vec<Weak<Waiting>>>>,
}

impl std::fmt::Debug for ScopeSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeSnapshot")
            .field("entries", &self.current().entries().len())
            .finish()
    }
}

thread_local! {
    static POLLING: Cell<bool> = const { Cell::new(false) };
}

/// This thread is in a [`ScopeSnapshot::poll_allowed`]: in a debug build,
/// asking for the scope there panics (module docs, "Lock order").
struct Polling;

impl Polling {
    fn begin() -> Self {
        POLLING.set(true);
        Self
    }

    fn assert_none() {
        debug_assert!(!POLLING.get(), "the scope was asked for under its guard");
    }
}

impl Drop for Polling {
    fn drop(&mut self) {
        POLLING.set(false);
    }
}

impl ScopeSnapshot {
    /// A snapshot holding `scope`.
    #[must_use]
    pub fn new(scope: Scope) -> Self {
        Self {
            slot: Arc::new(RwLock::new(Arc::new(scope))),
            #[cfg(feature = "impersonate")]
            waiting: Arc::default(),
        }
    }

    /// The scope now. A caller keeps the `Arc` for one decision.
    #[must_use]
    pub fn current(&self) -> Arc<Scope> {
        Polling::assert_none();
        Arc::clone(&self.slot.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Holds the live scope fixed while a caller makes and applies one
    /// security-sensitive decision. Scope replacement waits for this guard.
    pub(crate) fn lock_current(&self) -> RwLockReadGuard<'_, Arc<Scope>> {
        Polling::assert_none();
        self.slot.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Judges with `allows` and, if it passes, runs `poll`, under one guard:
    /// [`Self::replace`] comes wholly before the decision or after the poll.
    /// `poll` is one nonblocking poll; the guard never outlives it (module
    /// docs, "Lock order").
    pub(crate) fn poll_allowed<T, E>(
        &self,
        allows: impl FnOnce(&Arc<Scope>) -> Result<(), E>,
        poll: impl FnOnce() -> T,
    ) -> Result<T, E> {
        let scope = self.lock_current();
        let _polling = Polling::begin();
        allows(&scope)?;
        let polled = poll();
        drop(scope);
        Ok(polled)
    }

    /// Puts `scope` in force from the next check on, and returns the scope it
    /// replaced. bn-3hf calls this after saving `config.toml`.
    ///
    /// bn-1wv04: once it returns, no request that has not started goes to a
    /// destination `scope` does not cover (module docs).
    pub fn replace(&self, scope: Scope) -> Arc<Scope> {
        Polling::assert_none();
        let mut slot = self.slot.write().unwrap_or_else(PoisonError::into_inner);
        let old = std::mem::replace(&mut *slot, Arc::new(scope));
        // Under the slot's lock: two changes at once judge in their order.
        #[cfg(feature = "impersonate")]
        let withdrawn = self.withdraw(&slot);
        drop(slot);
        #[cfg(feature = "impersonate")]
        for cancel in withdrawn {
            cancel.wake_dispatch();
        }
        old
    }

    #[cfg(feature = "impersonate")]
    fn waiting(&self) -> MutexGuard<'_, Vec<Weak<Waiting>>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Decides the cancellation of every registered request that has not
    /// started and that `scope` does not cover; returns those to wake.
    #[cfg(feature = "impersonate")]
    fn withdraw(&self, scope: &Scope) -> Vec<DispatchCancelHandle> {
        let waiting: Vec<_> = self.waiting().iter().filter_map(Weak::upgrade).collect();
        waiting.iter().filter_map(|w| w.judge(scope)).collect()
    }
}

/// What an originated request's scope check passed, to judge it again
/// (module docs, "A change while a request waits"). It holds the request's
/// head, so its `Debug` shows nothing of it.
#[derive(Clone)]
pub(super) struct Scoped {
    gate: Gate,
    /// The scope that passed it: the one in force needs no second look.
    passed: Arc<Scope>,
    checked: Arc<Checked>,
}

struct Checked {
    /// The request (a raw send: each its bytes read as) and its names.
    requests: Vec<(Request, Extraction)>,
    facts: ConnectionFacts,
    destination: Destination,
    /// A raw send: judged with no spelling rule.
    raw: bool,
}

impl std::fmt::Debug for Scoped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scoped").finish_non_exhaustive()
    }
}

/// What a permit keeps of it: `None` for traffic that is not scope-bound.
#[derive(Debug, Clone, Default)]
pub(super) struct Kept(pub(super) Option<Scoped>);

/// Not part of a permit's identity, there or not: it repeats what the permit
/// was given for.
impl PartialEq for Kept {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Kept {}

impl Scoped {
    /// The check that passed, on `scope`. Not counted.
    fn check(&self, scope: &Scope) -> Result<(), Refusal> {
        let Checked {
            requests,
            facts,
            destination,
            raw,
        } = &*self.checked;
        requests.iter().try_for_each(|(request, names)| {
            if *raw {
                check_scope(scope, request, facts, destination, names)
            } else {
                check_originated_extracted(scope, request, facts, destination, names)
            }
        })
    }

    /// [`Self::check`] on `scope`, the one in force. Counted.
    fn recheck(&self, scope: &Arc<Scope>) -> Result<(), Refusal> {
        if Arc::ptr_eq(scope, &self.passed) {
            return Ok(());
        }
        self.check(scope).map_err(|r| self.gate.refuse(r))
    }
}

/// A request in the `impersonate` transport that a scope change can withdraw.
#[cfg(feature = "impersonate")]
struct Waiting {
    scoped: Scoped,
    cancel: Weak<dyn crate::stop::DispatchCancel>,
    /// Why it was withdrawn. Set under this lock together with the
    /// cancellation, so whoever sees the transport's error finds it.
    refusal: Mutex<Option<Refusal>>,
}

#[cfg(feature = "impersonate")]
impl Waiting {
    fn refusal(&self) -> Option<Refusal> {
        self.refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Withdraws the request if `scope` does not cover it and it has not
    /// started. One that has started is not woken: it finishes.
    fn judge(&self, scope: &Scope) -> Option<DispatchCancelHandle> {
        let cancel = self.cancel.upgrade()?;
        let refused = self.scoped.check(scope).err()?;
        let mut refusal = self.refusal.lock().unwrap_or_else(PoisonError::into_inner);
        if refusal.is_some() || cancel.cancel_dispatch() {
            return None;
        }
        *refusal = Some(self.scoped.gate.refuse(refused));
        drop(refusal);
        Some(cancel)
    }
}

/// A request's registration with the scope in force
/// ([`Permit::hold_scope`]). Dropping it ends it.
#[cfg(feature = "impersonate")]
pub(crate) struct ScopeHold(Arc<Waiting>);

#[cfg(feature = "impersonate")]
impl ScopeHold {
    /// The refusal of a request a scope change withdrew before it started.
    pub(crate) fn refusal(&self) -> Option<Refusal> {
        self.0.refusal()
    }
}

#[cfg(feature = "impersonate")]
impl Drop for ScopeHold {
    fn drop(&mut self) {
        let gone = Arc::as_ptr(&self.0);
        let mut waiting = self.0.scoped.gate.scope().waiting();
        if let Some(at) = waiting.iter().position(|w| w.as_ptr() == gone) {
            waiting.swap_remove(at);
        }
    }
}

impl Permit {
    /// Judges an originated request again if the scope has changed since its
    /// check (module docs, "A change while a request waits"), to save work
    /// for one that will be refused. Its start is [`Self::poll_start`].
    ///
    /// # Errors
    ///
    /// The scope refusal, counted.
    pub(crate) fn recheck_scope(&self) -> Result<(), Refusal> {
        self.scoped().map_or(Ok(()), |scoped| {
            scoped.recheck(&scoped.gate.scope().current())
        })
    }

    /// The start of a native request (module docs): the last scope decision
    /// and `poll`, the one poll that writes its first byte, under one guard.
    /// `poll` does not run when the scope refuses.
    ///
    /// # Errors
    ///
    /// The scope refusal, counted.
    pub(crate) fn poll_start<T>(&self, poll: impl FnOnce() -> T) -> Result<T, Refusal> {
        let Some(scoped) = self.scoped() else {
            return Ok(poll());
        };
        // Asked before the guard is taken, so that the write asks the census
        // again on its short path. A gate this closes refuses the write.
        if let Some(ticket) = crate::browser::gate::current_ticket() {
            let _ = ticket.allowed();
        }
        let scope = scoped.gate.scope();
        scope.poll_allowed(|scope| scoped.recheck(scope), poll)
    }

    /// Lets a scope change withdraw this request through `cancel` until it
    /// starts. Registered first and checked after, so no change is missed.
    /// `None` for traffic that is not scope-bound.
    ///
    /// # Errors
    ///
    /// The scope in force refuses it already.
    #[cfg(feature = "impersonate")]
    pub(crate) fn hold_scope(
        &self,
        cancel: &DispatchCancelHandle,
    ) -> Result<Option<ScopeHold>, Refusal> {
        let Some(scoped) = self.scoped() else {
            return Ok(None);
        };
        let hold = ScopeHold(Arc::new(Waiting {
            scoped: scoped.clone(),
            cancel: Arc::downgrade(cancel),
            refusal: Mutex::default(),
        }));
        scoped.gate.scope().waiting().push(Arc::downgrade(&hold.0));
        let scope = scoped.gate.scope().current();
        if !Arc::ptr_eq(&scope, &scoped.passed) {
            // Its task is here, so nobody waits to be woken.
            hold.0.judge(&scope);
        }
        hold.refusal().map_or(Ok(Some(hold)), Err)
    }
}

/// The originated-traffic check on one request: spelling, then scope (module
/// docs). Relayed traffic never comes here.
///
/// # Errors
///
/// `name-not-canonical` or `out-of-scope`, not yet counted.
pub fn check_originated(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: &Destination,
) -> Result<(), Refusal> {
    check_originated_extracted(
        scope,
        request,
        facts,
        destination,
        &extract_names(request, facts),
    )
}

/// [`check_originated`] with the request's names already extracted.
///
/// The caller read them once (`extraction` must be `extract_names(request,
/// facts)` for these same arguments) and the verdict is the same. The gate
/// reads the names once for the pass, the spelling rule and the scope.
///
/// # Errors
///
/// As [`check_originated`].
pub fn check_originated_extracted(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: &Destination,
    extraction: &Extraction,
) -> Result<(), Refusal> {
    check_originated_with(
        scope,
        request,
        facts,
        destination,
        extraction,
        Diagnostics::Detailed,
    )
}

/// Checks an intercept edit without disclosing wire authorities in the
/// refusal. The effective destination can still get a scope-add hint.
pub(crate) fn check_intercept_edit(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: &Destination,
) -> Result<(), Refusal> {
    check_originated_with(
        scope,
        request,
        facts,
        destination,
        &extract_names(request, facts),
        Diagnostics::DestinationOnly,
    )
}

#[derive(Clone, Copy)]
enum Diagnostics {
    Detailed,
    DestinationOnly,
}

fn check_originated_with(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: &Destination,
    extraction: &Extraction,
    diagnostics: Diagnostics,
) -> Result<(), Refusal> {
    not_canonical(extraction, diagnostics)?;
    scope
        .check_extracted(request, facts, Some(destination), extraction)
        .map_err(|out| match diagnostics {
            Diagnostics::Detailed => out_of_scope(&out, destination),
            Diagnostics::DestinationOnly
                if out.source == Some(ScopeSource::Destination) && out.host.is_some() =>
            {
                out_of_scope(&out, destination)
            }
            Diagnostics::DestinationOnly => {
                let mut refusal = Refusal::new(
                    RefusalCode::OutOfScope,
                    "a request authority is outside scope or could not be checked. Review the request authorities and edit again",
                );
                refusal.fix = Some(CommandLine::fixed("teapot intercept queue resume --help"));
                refusal
            }
        })
}

/// What a send's request-level check would refuse, without the pass.
///
/// [`Gate::permit_for`] for an originated request: the names
/// ([`super::decide::names_check`]: unreadable, disagreeing), then
/// spelling and scope. Nothing is counted. `flows replay --dry-run` reports
/// it, so a dry run names the refusal the send would give (bn-19hu).
///
/// # Errors
///
/// The refusal the send would give before the pass is asked.
pub fn dry_check(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: &Destination,
) -> Result<(), Refusal> {
    let extraction = extract_names(request, facts);
    super::decide::names_check(&extraction)?;
    check_originated_extracted(scope, request, facts, destination, &extraction)
}

/// [`dry_check`] for raw bytes, in the order [`Gate::permit_raw`] checks
/// them: scope for each request the bytes read as, then the names.
///
/// # Errors
///
/// The refusal the raw send would give before the pass is asked.
pub fn dry_check_raw(
    scope: &Scope,
    bytes: &[u8],
    facts: &ConnectionFacts,
    destination: &Destination,
    at: OffsetDateTime,
) -> Result<(), Refusal> {
    let mut extraction = Extraction::default();
    for request in &raw_requests(bytes, at)? {
        let names = extract_names(request, facts);
        check_scope(scope, request, facts, destination, &names)?;
        extraction.names.extend(names.names);
    }
    super::decide::names_check(&extraction).map(drop)
}

/// The scope half of [`check_originated`] alone: every name judged by its
/// canonical form, with no spelling rule (a raw send's, bn-2gv). `names` is
/// `extract_names(request, facts)`.
fn check_scope(
    scope: &Scope,
    request: &Request,
    facts: &ConnectionFacts,
    destination: &Destination,
    names: &Extraction,
) -> Result<(), Refusal> {
    scope
        .check_extracted(request, facts, Some(destination), names)
        .map_err(|out| out_of_scope(&out, destination))
}

fn not_canonical(extraction: &Extraction, diagnostics: Diagnostics) -> Result<(), Refusal> {
    let Some((source, name)) = extraction.noncanonical().next() else {
        return Ok(());
    };
    if matches!(diagnostics, Diagnostics::DestinationOnly) {
        return Err(Refusal::new(
            RefusalCode::NameNotCanonical,
            "a request authority uses a noncanonical host spelling",
        ));
    }
    let name = safe(name.as_str());
    Err(Refusal {
        code: RefusalCode::NameNotCanonical,
        message: safe(&format!(
            "the {} writes {name} in another spelling (a trailing dot, a full-stop variant or \
             Unicode); scope judged the canonical name and a server may route that spelling to \
             another host, so teapot does not send it",
            source.describe()
        )),
        fix: Some(CommandLine::with_classed(
            "write the host as `{}` (ASCII, no trailing dot; letter case does not matter)",
            &[(ArgClass::Filter, &name)],
        )),
        address: None,
        name: Some(name.into_boxed_str()),
    })
}

/// The refusal for an out-of-scope request to `destination`: the host, where
/// it came from, and the exact `teapot scope add <host>` as the fix.
#[must_use]
pub fn out_of_scope(out: &OutOfScope, destination: &Destination) -> Refusal {
    let fix = out.fix().as_ref().map_or_else(
        || CommandLine::fixed("name the host plainly, then add it with `teapot scope add <host>`"),
        crate::commands::scope::add_line,
    );
    // bn-3akz: the fix widens the scope; say so, and to whom it applies.
    let widen = out.host.as_ref().map_or_else(String::new, |host| {
        format!(
            "; adding it to the scope (the fix) is right only if {} belongs to the engagement",
            host_text(host)
        )
    });
    Refusal {
        code: RefusalCode::OutOfScope,
        message: safe(&format!(
            "teapot sends its own requests, and requests it changed, only to hosts in scope; \
             {}{widen}",
            out_of_scope_why(out, destination)
        )),
        fix: Some(fix),
        address: None,
        name: out
            .host
            .as_ref()
            .map(|h| safe(&host_text(h)).into_boxed_str()),
    }
}

/// Why, in words that say where the request would have gone (bn-19hu).
///
/// - A `Host` header naming another host than the destination: the request
///   would go to the destination with that `Host`; the fix only lets the
///   header through, it does not move the request, and the text says so.
/// - The destination's host in scope for another port, with a second port
///   on the wire: says so, since the fix is then the host alone.
/// - Anything else: the name, where it came from, and the destination.
fn out_of_scope_why(out: &OutOfScope, destination: &Destination) -> String {
    let to = destination_text(destination);
    let wire_host = matches!(
        out.source,
        Some(ScopeSource::Wire(NameSource::HostHeader(_)))
    );
    match &out.host {
        Some(host) if wire_host && host_text(host) != destination.host => {
            let h = host_text(host);
            let status = match out.reason {
                Reason::NotCovered => "is in scope only for another scheme, port or path",
                Reason::EmptyScope => "is out of scope (the scope is empty)",
                _ => "is out of scope",
            };
            format!(
                "the request would go to {to} with Host {h}, and {h} {status}, so it was not \
                 sent. Adding {h} to scope lets that Host header through; the request still \
                 goes to {to} (an absolute-form target names another destination)"
            )
        }
        _ if out.reason == Reason::NotCovered
            && out.origin.is_none()
            && out.source == Some(ScopeSource::Destination) =>
        {
            format!(
                "{out}, so the request to {to} was not sent: it also names another port (in \
                 the Host header or the target), which no one-port entry covers"
            )
        }
        _ => format!("{out}, so the request to {to} was not sent"),
    }
}

fn destination_text(destination: &Destination) -> String {
    let scheme = destination.scheme;
    if destination.host.contains(':') {
        format!("{scheme}://[{}]:{}", destination.host, destination.port)
    } else {
        format!("{scheme}://{}:{}", destination.host, destination.port)
    }
}

fn safe(text: &str) -> String {
    crate::text::display_safe(text).into_owned()
}

impl Gate {
    /// The scope this gate checks originated traffic against. The engine
    /// context holds a clone (`EngineCtx::scope`).
    #[must_use]
    pub fn scope(&self) -> &ScopeSnapshot {
        &self.inner.scope
    }

    /// The scope half of [`Gate::permit_for`]: nothing for relayed traffic,
    /// [`check_originated`] on the current scope otherwise, and what it
    /// passed. Counted.
    pub(super) fn scope_check(
        &self,
        query: &GateQuery<'_>,
        extraction: &Extraction,
    ) -> Result<Option<Scoped>, Refusal> {
        if query.provenance.is_relayed() {
            return Ok(None);
        }
        let scoped = Scoped {
            gate: self.clone(),
            passed: self.inner.scope.current(),
            checked: Arc::new(Checked {
                requests: vec![(query.request.clone(), extraction.clone())],
                facts: query.facts.clone(),
                destination: query.destination.clone(),
                raw: false,
            }),
        };
        scoped
            .check(&scoped.passed)
            .map_err(|r| self.refuse(r))
            .map(|()| Some(scoped))
    }

    /// The request-level check for a raw send (plan 6.2) of `bytes` to
    /// `destination`, on a connection with `facts` (default for a plain
    /// send; the upstream server name for TLS): every name the bytes carry
    /// (module docs, "Raw sends") must be in scope, and the pass state must
    /// allow originated traffic. The [`Permit`] names every one of them;
    /// hand it to `Connector::connect_for` so the pass's address check asks
    /// about each.
    ///
    /// Names that disagree with each other are not refused here (a raw send
    /// may carry them on purpose); each is judged on its own. Nor is a
    /// non-canonical spelling (lead decision 2026-11-20, bn-2gv): scope
    /// judges the canonical name, a pass destination that lists names still
    /// refuses the spelling at the address check, and
    /// [`Permit::noncanonical`] tells the sender to tag the flow
    /// `host-noncanonical`.
    ///
    /// # Errors
    ///
    /// The first refusal, counted.
    pub fn permit_raw(
        &self,
        bytes: &[u8],
        destination: &Destination,
        facts: &ConnectionFacts,
    ) -> Result<Permit, Refusal> {
        let requests = raw_requests(bytes, self.now()).map_err(|r| self.refuse(r))?;
        let scope = self.inner.scope.current();
        let mut extraction = Extraction::default();
        let mut checked = Vec::with_capacity(requests.len());
        for request in requests {
            let names = extract_names(&request, facts);
            check_scope(&scope, &request, facts, destination, &names)
                .map_err(|r| self.refuse(r))?;
            extraction.names.extend(names.names.iter().cloned());
            checked.push((request, names));
        }
        let mut permit = self.check_request(&extraction, Provenance::Originated)?;
        permit.bind_scope(Some(Scoped {
            gate: self.clone(),
            passed: scope,
            checked: Arc::new(Checked {
                requests: checked,
                facts: facts.clone(),
                destination: destination.clone(),
                raw: true,
            }),
        }));
        Ok(permit)
    }
}

/// The requests a raw send's bytes read as, for the checks only.
///
/// One per distinct request line found (none: one with no request line),
/// each with every `Host` value found anywhere in the bytes. Lines end at
/// `\n` or `\r`. `at` is their start time (the gate's clock; nothing reads
/// it).
///
/// # Errors
///
/// `name-unreadable` past [`MAX_RAW_HOSTS`] or [`MAX_RAW_REQUEST_LINES`].
pub fn raw_requests(bytes: &[u8], at: OffsetDateTime) -> Result<Vec<Request>, Refusal> {
    let mut hosts: Vec<&[u8]> = Vec::new();
    let mut lines: Vec<RequestLine> = Vec::new();
    for line in bytes.split(|b| matches!(b, b'\n' | b'\r')) {
        if let Some(value) = host_value(line) {
            if !hosts.contains(&value) {
                if hosts.len() == MAX_RAW_HOSTS {
                    return Err(too_many("Host values", MAX_RAW_HOSTS));
                }
                hosts.push(value);
            }
        } else if let Some(request_line) = request_line(line)
            && !lines.contains(&request_line)
        {
            if lines.len() == MAX_RAW_REQUEST_LINES {
                return Err(too_many("request lines", MAX_RAW_REQUEST_LINES));
            }
            lines.push(request_line);
        }
    }
    let mut headers = Headers::default();
    for host in hosts {
        headers.push("Host", host);
    }
    let request = |line: Option<RequestLine>| Request {
        line,
        headers: headers.clone(),
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(at),
    };
    if lines.is_empty() {
        return Ok(vec![request(None)]);
    }
    Ok(lines.into_iter().map(|l| request(Some(l))).collect())
}

const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn too_many(what: &str, max: usize) -> Refusal {
    Refusal::new(
        RefusalCode::NameUnreadable,
        format!(
            "the raw bytes carry more than {max} distinct {what}; teapot checks every one and \
             does not check that many"
        ),
    )
}

/// The value of a line that reads as a `Host` header: a name of `host` in
/// any case, with spaces or tabs around it, then `:`.
fn host_value(line: &[u8]) -> Option<&[u8]> {
    let colon = line.iter().position(|b| *b == b':')?;
    let name = line[..colon].trim_ascii();
    name.eq_ignore_ascii_case(b"host")
        .then(|| &line[colon + 1..])
}

/// A line that reads as a request line: `METHOD TARGET HTTP/x` or the
/// `METHOD TARGET` of HTTP/0.9 with a target that starts with `/` or holds
/// `://`. The method is a token (RFC 9110 5.6.2).
fn request_line(line: &[u8]) -> Option<RequestLine> {
    let mut words = line
        .split(|b| matches!(b, b' ' | b'\t'))
        .filter(|w| !w.is_empty());
    let method = words.next()?;
    let target = words.next()?;
    let version = words.next();
    if words.next().is_some() || !method.iter().all(|b| is_tchar(*b)) {
        return None;
    }
    let http09 = target.starts_with(b"/") || target.windows(3).any(|w| w == b"://");
    let version = match version {
        Some(b"HTTP/1.0") => HttpVersion::Http10,
        Some(b"HTTP/1.1") => HttpVersion::Http11,
        Some(v) if v.starts_with(b"HTTP/") => HttpVersion::Other(WireBytes::from(v)),
        None if http09 => HttpVersion::Http10,
        Some(_) | None => return None,
    };
    Some(RequestLine {
        method: WireBytes::from(method),
        target: WireBytes::from(target),
        version,
    })
}

impl From<&Refusal> for CommandError {
    /// Exit 4 with the refusal's stable code as `reason`, its message (with
    /// the address and name) and its fix. An `out-of-scope` refusal also
    /// carries the fix command as a `next` advice entry.
    fn from(refusal: &Refusal) -> Self {
        let mut message = String::new();
        if let Some(addr) = refusal.address {
            message.push_str(&addr.to_string());
            if let Some(name) = &refusal.name {
                message.push_str(" for ");
                message.push_str(name);
            }
            message.push_str(": ");
        }
        message.push_str(&refusal.message);
        let mut error = Self::refused(refusal.code(), message);
        if let Some(fix) = &refusal.fix {
            error = error.with_fix(fix.clone());
            if refusal.code == RefusalCode::OutOfScope {
                error = error.with_advice(Advice::next(fix.clone()));
            }
        }
        error
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::Scheme;
    use teapot_core::scope::ScopeEntry;

    use super::*;

    const AT: OffsetDateTime = time::macros::datetime!(2030-01-01 00:00 UTC);

    fn scope(entries: &[&str]) -> Scope {
        let mut s = Scope::default();
        for e in entries {
            let entry = ScopeEntry::parse(e).unwrap_or_else(|err| panic!("{e}: {err}"));
            assert_eq!(s.add(entry), Ok(true));
        }
        s
    }

    fn dest(host: &str) -> Destination {
        Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        }
    }

    fn get(target: &str, hosts: &[&str]) -> Request {
        let raw = hosts
            .iter()
            .fold(format!("GET {target} HTTP/1.1\r\n"), |acc, h| {
                acc + "Host: " + h + "\r\n"
            });
        raw_requests(raw.as_bytes(), AT)
            .expect("parse")
            .pop()
            .expect("request")
    }

    fn check(scope: &Scope, request: &Request, host: &str) -> Result<(), Refusal> {
        check_originated(scope, request, &ConnectionFacts::default(), &dest(host))
    }

    #[test]
    fn intercept_edit_refusals_discard_wire_names_before_building_errors() {
        const SECRET: &str = "sentinel-wire-auth-83mp2-z7dkq4-hn5xs8-yw9fj6-48gbr";
        let destination = dest("app.example.test");
        let scope = scope(&["app.example.test"]);
        let facts = ConnectionFacts::default();
        for (host, reason, next) in [
            (format!("{SECRET}.example.test"), "out-of-scope", true),
            (
                format!("{SECRET}.example.test."),
                "name-not-canonical",
                false,
            ),
            (format!("{SECRET}@example.test"), "out-of-scope", true),
        ] {
            let request = get("/", &[&destination.host, &host]);
            let refusal = check_intercept_edit(&scope, &request, &facts, &destination)
                .expect_err("wire authority refused");
            assert_eq!(refusal.code(), reason);
            assert!(refusal.name.is_none());
            let checked = crate::intercept::CheckError::Refused(Box::new(refusal.clone()));
            let error = CommandError::from(&refusal);
            assert_eq!(error.advice().len(), usize::from(next));
            assert!(error.fix().is_some_and(|fix| !fix.contains("scope add")));
            assert_eq!(error.reason(), reason);
            for root in [&checked as &dyn std::error::Error, &error] {
                let mut cause = Some(root);
                while let Some(error) = cause {
                    assert!(!error.to_string().contains(SECRET));
                    assert!(!format!("{error:?}").contains(SECRET));
                    cause = error.source();
                }
            }
            let envelope = serde_json::to_string(&error.to_envelope()).expect("envelope");
            assert!(!envelope.contains(SECRET));
        }
    }

    #[test]
    fn empty_scope_refuses_and_names_the_command() {
        let refusal = check(
            &Scope::default(),
            &get("/", &["app.example.test"]),
            "app.example.test",
        )
        .expect_err("empty scope");
        assert_eq!(refusal.code(), "out-of-scope");
        assert_eq!(
            refusal.fix.as_deref(),
            Some("teapot scope add app.example.test")
        );
        assert!(refusal.message.contains("the scope is empty"), "{refusal}");
        assert!(
            refusal.line().contains("http://app.example.test:80"),
            "{refusal}"
        );
    }

    #[test]
    fn every_name_and_the_path_must_be_in_scope() {
        let s = scope(&["app.example.test"]);
        assert_eq!(
            check(&s, &get("/x", &["app.example.test"]), "app.example.test"),
            Ok(())
        );
        // A Host out of scope on an in-scope destination, and the reverse.
        let r = check(&s, &get("/", &["third.example.net"]), "app.example.test").expect_err("host");
        assert_eq!(r.fix.as_deref(), Some("teapot scope add third.example.net"));
        assert!(
            r.message.contains(
                "the request would go to http://app.example.test:80 with Host third.example.net, \
                 and third.example.net is out of scope"
            ),
            "{r}"
        );
        assert!(
            r.message
                .contains("still goes to http://app.example.test:80"),
            "{r}"
        );
        let r = check(&s, &get("/", &["app.example.test"]), "third.example.net")
            .expect_err("destination");
        assert!(r.message.contains("(destination)"), "{r}");
        assert!(
            r.message
                .contains("right only if third.example.net belongs to the engagement"),
            "{r}"
        );
        // A path glob binds the path.
        let mut entry = ScopeEntry::parse("app.example.test").expect("entry");
        entry = entry.with_path("/api/*").expect("path");
        let s = Scope::from_entries(vec![entry]).expect("scope");
        assert_eq!(
            check(
                &s,
                &get("/api/x", &["app.example.test"]),
                "app.example.test"
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &s,
                &get("/api/../admin", &["app.example.test"]),
                "app.example.test"
            )
            .expect_err("path")
            .code(),
            "out-of-scope"
        );
    }

    #[test]
    fn a_noncanonical_spelling_is_refused_even_when_in_scope() {
        let s = scope(&["app.example.test"]);
        for spelling in ["app.example.test.", "app\u{ff0e}example.test"] {
            let r = check(&s, &get("/", &[spelling]), "app.example.test").expect_err(spelling);
            assert_eq!(r.code(), "name-not-canonical", "{spelling}");
            assert!(
                r.fix
                    .as_deref()
                    .is_some_and(|f| f.contains("`app.example.test`")),
                "{r}"
            );
        }
        // Letter case is not a spelling.
        assert_eq!(
            check(&s, &get("/", &["APP.Example.test"]), "app.example.test"),
            Ok(())
        );
    }

    #[test]
    fn raw_bytes_carry_every_host_and_request_line() {
        let bytes = b"GET /a HTTP/1.1\r\nHost: app.example.test\r\n\r\n\
                      POST http://third.example.net/b HTTP/1.1\r\nhOsT : other.example\r\n\r\n\
                      body line\nGET /a HTTP/1.1\r\nHost: app.example.test\r\n";
        let requests = raw_requests(bytes, AT).expect("parse");
        assert_eq!(requests.len(), 2, "duplicate request lines once");
        for r in &requests {
            let hosts: Vec<&[u8]> = r.headers.get_all(b"host").collect();
            assert_eq!(hosts.len(), 2, "{hosts:?}");
        }
        let s = scope(&["app.example.test", "other.example"]);
        let r = requests
            .iter()
            .try_for_each(|req| check(&s, req, "app.example.test"))
            .expect_err("third");
        assert_eq!(r.fix.as_deref(), Some("teapot scope add third.example.net"));
        // Bytes with no request line still have every Host checked.
        let only = raw_requests(b"\x00\x01garbage\nHost: third.example.net\n", AT).expect("parse");
        assert_eq!(only.len(), 1);
        assert!(only[0].line.is_none());
        assert!(check(&s, &only[0], "app.example.test").is_err());
        // Any token is a method; HTTP/0.9 lines count too.
        for line in [
            &b"M-SEARCH http://third.example.net/ HTTP/1.1\r\nHost: app.example.test\r\n"[..],
            b"Host: app.example.test\r\nGET http://third.example.net/\r\n",
        ] {
            let requests = raw_requests(line, AT).expect("parse");
            assert!(
                requests
                    .iter()
                    .any(|req| check(&s, req, "app.example.test").is_err()),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn raw_bytes_are_bounded() {
        let mut bytes = Vec::new();
        for i in 0..=MAX_RAW_HOSTS {
            bytes.extend_from_slice(format!("Host: h{i}.example\r\n").as_bytes());
        }
        assert_eq!(
            raw_requests(&bytes, AT).expect_err("hosts").code(),
            "name-unreadable"
        );
        let mut bytes = Vec::new();
        for i in 0..=MAX_RAW_REQUEST_LINES {
            bytes.extend_from_slice(format!("GET /{i} HTTP/1.1\r\n").as_bytes());
        }
        assert!(raw_requests(&bytes, AT).is_err());
        // Repeats are one each, however many.
        let bytes = b"GET / HTTP/1.1\r\nHost: a.example\r\n".repeat(1000);
        assert_eq!(raw_requests(&bytes, AT).expect("parse").len(), 1);
    }

    #[test]
    fn the_snapshot_swaps_for_the_next_check() {
        let snapshot = ScopeSnapshot::default();
        let held = snapshot.current();
        assert!(held.is_empty());
        let old = snapshot.replace(scope(&["app.example.test"]));
        assert!(old.is_empty());
        assert!(held.is_empty(), "a check in flight keeps its scope");
        let shared = snapshot.clone();
        snapshot.replace(scope(&["app.example.test", "api.example.test"]));
        assert_eq!(shared.current().entries().len(), 2, "clones share the slot");
    }

    #[test]
    fn a_refusal_becomes_exit_4_with_the_command_in_fix_and_advice() {
        let refusal = check(
            &Scope::default(),
            &get("/", &["app.example.test"]),
            "app.example.test",
        )
        .expect_err("empty");
        let error = CommandError::from(&refusal);
        assert_eq!(error.exit(), teapot_api::registry::Exit::Refused);
        assert_eq!(error.reason(), "out-of-scope");
        assert_eq!(error.fix(), Some("teapot scope add app.example.test"));
        let json = serde_json::to_value(error.to_envelope()).expect("json");
        assert_eq!(json["error"]["reason"], "out-of-scope");
        assert_eq!(json["error"]["fix"], "teapot scope add app.example.test");
        assert_eq!(json["advice"][0]["type"], "next");
        assert_eq!(
            json["advice"][0]["command"],
            "teapot scope add app.example.test"
        );
        // Through the socket the advice survives.
        assert_eq!(
            CommandError::from_envelope(&error.to_envelope()).as_ref(),
            Some(&error)
        );
        // Another refusal keeps its fix but adds no advice.
        let other = CommandError::from(&Refusal::new(RefusalCode::PassRequired, "x"));
        assert!(other.fix().is_some());
        assert_eq!(other.advice(), []);
    }
}

/// bn-3dh0: the gate reads a request's names once. The old decision code,
/// kept as the reference, is held to the new one over generated requests,
/// connection facts, scopes, destinations and provenances: the same `Ok`
/// (the same [`Permit`]) or the same [`Refusal`], code, message and fix.
#[cfg(test)]
mod differential {
    use std::path::Path;
    use std::sync::{Arc, LazyLock, Mutex};

    use proptest::prelude::*;
    use teapot_core::flow::connection::Scheme;
    use teapot_core::flow::{Origin, TlsFacts, WireBytes};
    use teapot_core::scope::ScopeEntry;

    use super::*;
    use crate::pipeline::provenance::{EditScope, FlowProvenance, ListenerRole};

    const AT: OffsetDateTime = time::macros::datetime!(2030-01-01 12:00 UTC);

    #[derive(Debug)]
    struct Noon;

    impl crate::clock::Clock for Noon {
        fn now_utc(&self) -> OffsetDateTime {
            AT
        }

        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    struct Gates {
        _dir: tempfile::TempDir,
        unbound: Gate,
        bound: Gate,
    }

    /// An unbound gate and one bound to a pass that lists `app.test` (by
    /// name) and `127.0.0.1`, shared by every case (a case only replaces the
    /// scope).
    static GATES: LazyLock<Mutex<Gates>> = LazyLock::new(|| {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let text = "format = 1\nid = \"diff\"\nname = \"diff\"\n\n[approval]\n\
             owner = \"Owner\"\nreference = \"unit\"\noperator = \"tester\"\n\
             valid_from = \"2030-01-01T00:00:00Z\"\nvalid_until = \"2030-01-02T00:00:00Z\"\n\
             revoked = false\n\n[[destination]]\nlabel = \"app\"\naddress = \"192.0.2.10\"\n\
             protocol = \"tcp\"\nports = \"80-8443\"\nnames = [\"app.test\"]\n\n\
             [[destination]]\nlabel = \"lo\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\n\
             ports = \"80-65535\"\n";
        let path: &Path = &dir.path().join("diff.pass.toml");
        std::fs::write(path, text).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let bound = Gate::bound(
            hallpass::load(path).expect("load"),
            super::super::GateSettings::default(),
            Arc::new(Noon),
        );
        let unbound = Gate::unbound(super::super::GateSettings::default(), Arc::new(Noon));
        Mutex::new(Gates {
            _dir: dir,
            unbound,
            bound,
        })
    });

    // The old code, as it was before the names were passed in.

    fn old_check_originated(
        scope: &Scope,
        request: &Request,
        facts: &ConnectionFacts,
        destination: &Destination,
    ) -> Result<(), Refusal> {
        let extraction = extract_names(request, facts);
        not_canonical(&extraction, Diagnostics::Detailed)?;
        scope
            .check(request, facts, Some(destination))
            .map_err(|out| out_of_scope(&out, destination))
    }

    fn old_dry_check(
        scope: &Scope,
        request: &Request,
        facts: &ConnectionFacts,
        destination: &Destination,
    ) -> Result<(), Refusal> {
        super::super::decide::names_check(&extract_names(request, facts))?;
        old_check_originated(scope, request, facts, destination)
    }

    fn old_dry_check_raw(
        scope: &Scope,
        bytes: &[u8],
        facts: &ConnectionFacts,
        destination: &Destination,
    ) -> Result<(), Refusal> {
        let mut extraction = Extraction::default();
        for request in &raw_requests(bytes, AT)? {
            scope
                .check(request, facts, Some(destination))
                .map_err(|out| out_of_scope(&out, destination))?;
            extraction.names.extend(extract_names(request, facts).names);
        }
        super::super::decide::names_check(&extraction).map(drop)
    }

    fn old_permit_raw(
        gate: &Gate,
        bytes: &[u8],
        destination: &Destination,
        facts: &ConnectionFacts,
    ) -> Result<Permit, Refusal> {
        let requests = raw_requests(bytes, AT).map_err(|r| gate.refuse(r))?;
        let scope = gate.scope().current();
        let mut extraction = Extraction::default();
        for request in &requests {
            scope
                .check(request, facts, Some(destination))
                .map_err(|out| out_of_scope(&out, destination))
                .map_err(|r| gate.refuse(r))?;
            extraction.names.extend(extract_names(request, facts).names);
        }
        gate.check_request(&extraction, Provenance::Originated)
    }

    fn old_permit_for(gate: &Gate, query: &GateQuery<'_>) -> Result<Permit, Refusal> {
        use crate::gate::pipeline::{destination_moved, judged_facts};
        let facts = judged_facts(query.facts, destination_moved(query));
        let extraction = extract_names(query.request, &facts);
        let permit = gate.check_request(&extraction, query.provenance.policy())?;
        if !query.provenance.is_relayed() {
            old_check_originated(
                &gate.scope().current(),
                query.request,
                &facts,
                query.destination,
            )
            .map_err(|r| gate.refuse(r))?;
        }
        Ok(permit)
    }

    // The generators.

    fn nasty_host() -> impl Strategy<Value = &'static str> {
        proptest::sample::select(vec![
            "app.test",
            "APP.Test",
            "app.test.",
            "app.test:80",
            "app.test:8080",
            "App.Test:443",
            "other.test",
            "sub.app.test",
            "b\u{fc}cher.test",
            "B\u{dc}CHER.test",
            "xn--bcher-kva.test",
            "xn--bcher-kva.test.",
            "app\u{3002}test",
            "app%2etest",
            "user@app.test",
            "user:pw@app.test:443",
            "127.0.0.1",
            "127.0.0.1:18481",
            "127.0.0.2",
            "[::1]",
            "[::1]:8443",
            "[::2]",
            "0x7f.1",
            "*.test",
            "xn--",
            "a b",
            "",
        ])
    }

    fn nasty_target() -> impl Strategy<Value = String> {
        let path = proptest::sample::select(vec!["", "/", "/a", "/a/../b", "/%2e%2e/x", "?q"]);
        let scheme = proptest::sample::select(vec!["http", "HTTPS", "ftp"]);
        prop_oneof![
            path.clone().prop_map(|p| format!("/{p}")),
            Just("*".to_owned()),
            nasty_host().prop_map(str::to_owned),
            (scheme, nasty_host(), path).prop_map(|(s, h, p)| format!("{s}://{h}{p}")),
        ]
    }

    fn nasty_scope() -> impl Strategy<Value = Scope> {
        let entry = proptest::sample::select(vec![
            "app.test",
            "other.test",
            "bücher.test",
            "http://app.test:8080",
            "https://app.test",
            "127.0.0.1",
            "127.0.0.1:18481",
            "[::1]",
            "https://[::1]:8443",
        ]);
        proptest::collection::vec(entry, 0..4).prop_map(|entries| {
            let mut s = Scope::default();
            for e in entries {
                let entry = ScopeEntry::parse(e).unwrap_or_else(|err| panic!("{e}: {err}"));
                let _ = s.add(entry);
            }
            s
        })
    }

    fn request(method: &str, target: &str, hosts: &[&str], no_line: bool) -> Request {
        let mut raw = format!("{method} {target} HTTP/1.1\r\n");
        for h in hosts {
            raw.push_str("Host: ");
            raw.push_str(h);
            raw.push_str("\r\n");
        }
        let mut r = super::raw_requests(raw.as_bytes(), AT)
            .ok()
            .and_then(|mut v| v.pop())
            .unwrap_or_else(|| {
                super::raw_requests(b"GET / HTTP/1.1\r\n", AT)
                    .expect("parse")
                    .remove(0)
            });
        // Set the exact bytes (the raw reader splits on line ends and
        // trims; the headers and target must be what was generated).
        if let Some(line) = r.line.as_mut() {
            line.method = WireBytes::from(method);
            line.target = WireBytes::from(target);
        }
        r.headers = teapot_core::flow::Headers::default();
        for h in hosts {
            r.headers.push("Host", *h);
        }
        if no_line {
            r.line = None;
        }
        r
    }

    fn tls(name: &str) -> TlsFacts {
        TlsFacts {
            version: "TLSv1_3".to_owned(),
            cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
            sni: Some(name.to_owned()),
            alpn: None,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// Old and new decide every originated check the same way: the
        /// gate's `permit_for` (bound and unbound, every provenance and
        /// edit), `check_originated`, `dry_check`, `dry_check_raw` and
        /// `permit_raw`.
        #[test]
        fn the_gate_decides_as_it_did_before(
            method in proptest::sample::select(vec!["GET", "CONNECT", "connect", "OPTIONS"]),
            target in nasty_target(),
            hosts in proptest::collection::vec(nasty_host(), 0..3),
            no_line in proptest::bool::weighted(0.05),
            connect_authority in proptest::option::of(nasty_host()),
            client_sni in proptest::option::of(nasty_host()),
            server_sni in proptest::option::of(nasty_host()),
            scope in nasty_scope(),
            dest_host in nasty_host(),
            dest_port in proptest::sample::select(vec![80_u16, 443, 8080, 8443, 18481]),
            https_dest: bool,
            provenance in 0_usize..6,
            bound: bool,
        ) {
            let r = request(method, &target, &hosts, no_line);
            let facts = ConnectionFacts {
                connect_authority: connect_authority.map(WireBytes::from),
                client_tls: client_sni.map(tls),
                server_tls: server_sni.map(|n| teapot_core::flow::connection::ServerTls {
                    facts: tls(n),
                    chain: Vec::new(),
                    verification: teapot_core::flow::connection::Verification::Verified,
                }),
                ..ConnectionFacts::default()
            };
            let scheme = if https_dest { Scheme::Https } else { Scheme::Http };
            let d = Destination { scheme, host: dest_host.to_owned(), port: dest_port };
            let mut prov = match provenance {
                0 | 4 | 5 => FlowProvenance::from_listener(ListenerRole::Main),
                1 => FlowProvenance::from_listener(ListenerRole::Job(Origin::Crawl)),
                2 => FlowProvenance::originated(Origin::Replay, None),
                _ => FlowProvenance::from_listener(ListenerRole::Unknown),
            };
            match provenance {
                4 => { prov.note_edit(EditScope::Content); }
                5 => { prov.note_edit(EditScope::Destination); }
                _ => {}
            }

            // Pure functions.
            prop_assert_eq!(
                check_originated(&scope, &r, &facts, &d),
                old_check_originated(&scope, &r, &facts, &d)
            );
            prop_assert_eq!(
                dry_check(&scope, &r, &facts, &d),
                old_dry_check(&scope, &r, &facts, &d)
            );
            let raw = format!(
                "{method} {target} HTTP/1.1\r\nHost: {}\r\n\r\nGET /x HTTP/1.1\r\nHost: {dest_host}\r\n",
                hosts.first().copied().unwrap_or("")
            );
            prop_assert_eq!(
                dry_check_raw(&scope, raw.as_bytes(), &facts, &d, AT),
                old_dry_check_raw(&scope, raw.as_bytes(), &facts, &d)
            );

            // The gate.
            let gates = GATES.lock().unwrap_or_else(PoisonError::into_inner);
            let gate = if bound { &gates.bound } else { &gates.unbound };
            gate.scope().replace(scope);
            let query = GateQuery {
                request: &r,
                destination: &d,
                provenance: &prov,
                facts: &facts,
            };
            prop_assert_eq!(
                gate.permit_for(&query),
                old_permit_for(gate, &query)
            );
            prop_assert_eq!(
                gate.permit_raw(raw.as_bytes(), &d, &facts),
                old_permit_raw(gate, raw.as_bytes(), &d, &facts)
            );
        }
    }
}
