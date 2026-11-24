//! Provenance fixed at entry and kept through edits: relayed only if no stage
//! changed it (plan 6.5, decision of 2026-11-19 on edits to relayed traffic).
//!
//! # The rules, and how they are kept
//!
//! - **The constructor decides.** A [`FlowProvenance`] is made in one of two
//!   ways: [`FlowProvenance::from_listener`] for a request a client sent
//!   through a teapot listener, and [`FlowProvenance::originated`] for a
//!   request teapot builds itself (replay, scan and the rest). Only a client on
//!   the main listener is relayed; a job's listener is originated (plan 6.3);
//!   a listener whose role is not known is originated ("if it cannot be told
//!   which, it is originated").
//! - **Never upgraded.** The fields are private. The only change after
//!   construction is [`FlowProvenance::note_edit`], which can only widen the
//!   recorded edit (none, then content, then destination). So the policy
//!   provenance can go from relayed to originated, never back, and nothing
//!   can make an originated request relayed.
//! - **What was entered is kept.** [`FlowProvenance::entered`] is the
//!   provenance at entry and never changes: the flow still says "a client
//!   sent this", while [`FlowProvenance::policy`] (what the gate reads, and
//!   what the store records) is originated once teapot changed it. An edited
//!   request is teapot's request (plan 6.5).
//! - **Content or destination (D1).** An edit of the content (headers,
//!   start line, body, trailers) is checked for scope and pass but spends no
//!   pass unit. An edit of the destination (`map-remote`, an intercept edit of
//!   the host) makes a new request in every sense and spends one unit.
//!   [`FlowProvenance::edit`] says which; [`FlowProvenance::spends_unit`] is
//!   the answer the M2 allocator (bn-ppz) reads.
//!
//! The pipeline calls `note_edit` itself, from a comparison of the request
//! before and after each stage (`body_phase`), so a stage cannot edit a
//! request without the edit being recorded.
//!
//! Owner: bn-3ad.

use teapot_core::flow::{FlowId, Origin, Provenance};

/// Which kind of listener a client connected to (plan 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListenerRole {
    /// The main listener, for the operator's browser and tools. The only
    /// source of relayed traffic.
    Main,
    /// A listener the engine opened for one job's browser (a crawl, a
    /// clearance solve). Whatever arrives there is that job's traffic and is
    /// originated, whatever page script caused it.
    Job(Origin),
    /// The role is not known. Treated as originated.
    Unknown,
}

/// What stages changed in a request, in increasing order of consequence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EditScope {
    /// Nothing was changed.
    #[default]
    None,
    /// The start line, headers, body or trailers changed, but not where the
    /// request goes. Scope and pass apply; no pass unit is spent.
    Content,
    /// Where the request goes changed: a new request in every sense, one
    /// pass unit.
    Destination,
}

impl EditScope {
    /// The tag recorded on the flow for this edit, or `None` for no edit.
    /// The store has no column for it yet: bn-ppz reads the tag, or moves it
    /// to a column.
    #[must_use]
    pub const fn tag(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Content => Some(EDITED_CONTENT_TAG),
            Self::Destination => Some(EDITED_DESTINATION_TAG),
        }
    }
}

/// Tag on a flow whose request a stage changed in content only.
pub const EDITED_CONTENT_TAG: &str = "edited-content";

/// Tag on a flow whose request a stage sent somewhere else.
pub const EDITED_DESTINATION_TAG: &str = "edited-destination";

/// A flow's provenance: fixed at entry, kept through edits (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowProvenance {
    entered: Provenance,
    origin: Origin,
    parent: Option<FlowId>,
    edit: EditScope,
    /// True once a clearance supplied outgoing identity. Monotonic: later
    /// stages and edits cannot make the captured credentials ordinary.
    clearance: bool,
}

impl FlowProvenance {
    /// A request a client sent through a listener with this role: relayed on
    /// the main listener, originated otherwise.
    #[must_use]
    pub const fn from_listener(role: ListenerRole) -> Self {
        let (entered, origin) = match role {
            ListenerRole::Main => (Provenance::Relayed, Origin::Proxy),
            ListenerRole::Job(origin) => (Provenance::Originated, origin),
            ListenerRole::Unknown => (Provenance::Originated, Origin::Proxy),
        };
        Self {
            entered,
            origin,
            parent: None,
            edit: EditScope::None,
            clearance: false,
        }
    }

    /// A request teapot builds on its own account (replay, `requests send`,
    /// crawl, scan, fuzz, a script), derived from `parent` when there is one.
    #[must_use]
    pub const fn originated(origin: Origin, parent: Option<FlowId>) -> Self {
        Self {
            entered: Provenance::Originated,
            origin,
            parent,
            edit: EditScope::None,
            clearance: false,
        }
    }

    /// The provenance at entry. Never changes.
    #[must_use]
    pub const fn entered(&self) -> Provenance {
        self.entered
    }

    /// The provenance the gate and the store use: relayed only when it
    /// entered relayed and no stage changed it.
    #[must_use]
    pub const fn policy(&self) -> Provenance {
        if self.clearance {
            return Provenance::ClearanceSent;
        }
        match (self.entered, self.edit) {
            (Provenance::Relayed, EditScope::None) => Provenance::Relayed,
            _ => Provenance::Originated,
        }
    }

    /// True when the gate must treat the request as relayed (the pass's
    /// relay allowance applies).
    #[must_use]
    pub const fn is_relayed(&self) -> bool {
        matches!(self.policy(), Provenance::Relayed)
    }

    /// What produced the flow.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// The flow this one was derived from.
    #[must_use]
    pub const fn parent(&self) -> Option<FlowId> {
        self.parent
    }

    /// What stages changed so far.
    #[must_use]
    pub const fn edit(&self) -> EditScope {
        self.edit
    }

    /// True when the request spends one pass unit (plan 9.5, "Ceilings"):
    /// teapot generated it, or it changed a relayed request's destination.
    /// An edit to a request a client was sending anyway spends nothing.
    #[must_use]
    pub const fn spends_unit(&self) -> bool {
        match self.entered {
            Provenance::Originated | Provenance::Clearance | Provenance::ClearanceSent => true,
            Provenance::Relayed => matches!(self.edit, EditScope::Destination),
        }
    }

    /// Records that a clearance supplied the outgoing identity. Returns true
    /// only for the first transition, so capture writes one immutable update.
    pub(crate) const fn note_clearance(&mut self) -> bool {
        let changed = !self.clearance;
        self.clearance = true;
        changed
    }

    /// Records that a stage changed the request. Only widens: a smaller
    /// scope than the one recorded changes nothing. Returns true when the
    /// policy provenance changed (relayed became originated).
    pub(crate) fn note_edit(&mut self, scope: EditScope) -> bool {
        let before = self.policy();
        if scope > self.edit {
            self.edit = scope;
        }
        before != self.policy()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_main_listener_is_relayed() {
        assert!(FlowProvenance::from_listener(ListenerRole::Main).is_relayed());
        let job = FlowProvenance::from_listener(ListenerRole::Job(Origin::Crawl));
        assert_eq!(job.policy(), Provenance::Originated);
        assert_eq!(job.origin(), Origin::Crawl);
        let unknown = FlowProvenance::from_listener(ListenerRole::Unknown);
        assert_eq!(unknown.policy(), Provenance::Originated);
        let replay = FlowProvenance::originated(Origin::Replay, Some(FlowId(4)));
        assert_eq!(replay.policy(), Provenance::Originated);
        assert_eq!(replay.parent(), Some(FlowId(4)));
    }

    #[test]
    fn an_edit_makes_relayed_originated_and_entry_is_kept() {
        let mut p = FlowProvenance::from_listener(ListenerRole::Main);
        assert!(!p.spends_unit());
        assert!(p.note_edit(EditScope::Content));
        assert_eq!(p.policy(), Provenance::Originated);
        assert_eq!(p.entered(), Provenance::Relayed);
        assert_eq!(p.edit(), EditScope::Content);
        assert!(!p.spends_unit(), "a content edit spends no unit");
        assert!(!p.note_edit(EditScope::Destination), "already originated");
        assert!(p.spends_unit(), "a destination edit is a new request");
        // Never narrowed back.
        assert!(!p.note_edit(EditScope::None));
        assert!(!p.note_edit(EditScope::Content));
        assert_eq!(p.edit(), EditScope::Destination);
        assert_eq!(p.policy(), Provenance::Originated);
    }

    #[test]
    fn originated_always_spends_and_never_becomes_relayed() {
        let mut p = FlowProvenance::originated(Origin::Scan, None);
        assert!(p.spends_unit());
        assert!(!p.note_edit(EditScope::Content));
        assert_eq!(p.policy(), Provenance::Originated);
        assert_eq!(EditScope::Content.tag(), Some(EDITED_CONTENT_TAG));
        assert_eq!(EditScope::None.tag(), None);
    }

    #[test]
    fn clearance_is_monotonic_and_keeps_originated_policy() {
        let mut p = FlowProvenance::originated(Origin::Replay, None);
        assert!(p.note_clearance());
        assert_eq!(p.policy(), Provenance::ClearanceSent);
        assert!(!p.is_relayed());
        assert!(p.spends_unit());
        assert!(!p.note_clearance(), "a second mark changes nothing");
        assert!(!p.note_edit(EditScope::Content));
        assert_eq!(p.policy(), Provenance::ClearanceSent);
    }
}
