//! Flow state, origin and provenance.
//!
//! State (live, intercepted, complete, error, passthrough, malformed,
//! interrupted), origin (proxy, replay, crawl, scan, fuzz, script, import) with
//! parent, and provenance (relayed, originated, or clearance-originated;
//! unknown is originated).
//!
//! Owner: bn-2at. Provenance rules are applied by bn-3ad.

name_enum! {
    /// Where a flow is in its life. The JSON and store form is the name.
    ///
    /// Non-exhaustive: later milestones may add states, and readers of a
    /// project written by a newer teapot must cope.
    #[non_exhaustive]
    pub enum FlowState {
        /// Being relayed now. A flow still `live` after a crash is marked
        /// `interrupted` at start-up (plan 6.6).
        Live = "live",
        /// Held by an intercept rule, waiting for a person or agent.
        Intercepted = "intercepted",
        /// Request and response relayed in full.
        Complete = "complete",
        /// Ended by an error (upstream unreachable, TLS failure, refused by the
        /// gate, timeout). `Flow::error` says which.
        Error = "error",
        /// A tunnel relayed without interception (ignored or pinned host); only
        /// the summary is recorded.
        Passthrough = "passthrough",
        /// A message without one unambiguous framing: kept with its bytes, not
        /// forwarded (plan 6.2).
        Malformed = "malformed",
        /// Cut short after part of it was forwarded, or left `live` by a crash.
        Interrupted = "interrupted",
    }
}

impl FlowState {
    /// True for states a flow does not leave.
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Live | Self::Intercepted)
    }
}

name_enum! {
    /// What produced a flow. Fixed when the flow is created.
    ///
    /// Non-exhaustive: features add origins, and consumers must accept ones
    /// they do not know.
    #[non_exhaustive]
    pub enum Origin {
        /// Traffic through a proxy listener.
        Proxy = "proxy",
        /// `flows replay` or a repeat of another flow (`parent` is set).
        Replay = "replay",
        /// The crawler, including its browser's job listener.
        Crawl = "crawl",
        /// The active scanner.
        Scan = "scan",
        /// The fuzzer.
        Fuzz = "fuzz",
        /// A Lua script or a raw send from a command.
        Script = "script",
        /// Imported from a file such as a HAR (M2). Never sent by teapot.
        Import = "import",
        // M5 (notes/m5-layout.md, bn-2qw2): the two new job kinds that send.
        // The passive runner (bn-hga0) skips scan, fuzz, race and minimise
        // flows by default.
        /// A request of a race (`flows race`, bn-ubh3 and bn-31fz).
        Race = "race",
        /// A request of `flows minimise` or a scan's reproduction (bn-ouj1).
        Minimise = "minimise",
        /// A clearance solve's browser traffic.
        ClearanceSolve = "clearance-solve",
        // M6.5 (notes/m6-5-layout.md): one origin per bone, in merge order.
        // bn-2bvs: a probe of `params discover`. Its candidate names are not
        // observations: the site-map follower folds none of its parameters.
        /// A request of `params discover` (bn-2bvs).
        ParamsDiscover = "params-discover",
        // bn-1hvi: a control or a case of `token attack`. Like a
        // `params discover` probe, its forged tokens are not observations:
        // the site-map follower folds none of it.
        /// A request of `token attack` (bn-1hvi).
        TokenAttack = "token-attack",
    }
}

impl Origin {
    /// teapot's own active traffic: requests that carry a payload or repeat
    /// one, not the application's own requests. The passive runner skips
    /// them by default, and a scan or `authz compare` never selects them as
    /// a seed (bn-3a33).
    pub const ACTIVE: &'static [Self] = &[
        Self::Scan,
        Self::Fuzz,
        Self::Race,
        Self::Minimise,
        Self::ParamsDiscover,
        Self::TokenAttack,
    ];

    /// True for an origin in [`Self::ACTIVE`].
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Scan
                | Self::Fuzz
                | Self::Race
                | Self::Minimise
                | Self::ParamsDiscover
                | Self::TokenAttack
        )
    }
}

name_enum! {
    /// Which policy a request falls under (plan 6.5).
    ///
    /// Fixed when the flow enters the engine and kept through edits and
    /// retries, except that an edit turns `relayed` into `originated`. The
    /// default is `originated`: if it cannot be told which, it is originated.
    #[derive(Default)]
    pub enum Provenance {
        /// From a client on the main listener, changed by no stage. Only this
        /// gets the pass's relay allowance.
        Relayed = "relayed",
        /// Sent on teapot's own account, from a job listener, or a relayed
        /// request that teapot changed in destination, credentials or content.
        #[default]
        Originated = "originated",
        /// Originated traffic whose outgoing cookie and browser identity were
        /// replaced from the clearance store. This is capture provenance,
        /// not a policy relaxation: it has every restriction of
        /// [`Self::Originated`].
        Clearance = "clearance",
        /// Originated traffic whose sent request received clearance identity,
        /// while its recorded received request remains ordinary client
        /// evidence (the job-listener pipeline shape).
        ClearanceSent = "clearance-sent",
    }
}

impl Provenance {
    /// The provenance after a stage changed the request: originated, while
    /// preserving clearance provenance once recorded.
    /// bn-3ad decides which changes count.
    #[must_use]
    pub const fn after_edit(self) -> Self {
        match self {
            Self::Clearance | Self::ClearanceSent => self,
            Self::Relayed | Self::Originated => Self::Originated,
        }
    }

    /// True only for traffic that can receive the pass's relay allowance.
    #[must_use]
    pub const fn is_relayed(self) -> bool {
        matches!(self, Self::Relayed)
    }

    /// True when the store recorded clearance-derived outgoing identity.
    #[must_use]
    pub const fn is_clearance(self) -> bool {
        matches!(self, Self::Clearance | Self::ClearanceSent)
    }

    /// True when clearance identity can be present in the received request
    /// form. `ReplayClient` capture records its post-hook request in both forms.
    #[must_use]
    pub const fn clearance_on_received(self) -> bool {
        matches!(self, Self::Clearance)
    }

    /// True when clearance identity can be present in the sent request form.
    #[must_use]
    pub const fn clearance_on_sent(self) -> bool {
        self.is_clearance()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_json() {
        for &s in FlowState::ALL {
            assert_eq!(serde_json::to_value(s).ok(), Some(s.as_str().into()));
            assert_eq!(s.as_str().parse::<FlowState>().ok(), Some(s));
        }
        for &o in Origin::ALL {
            assert_eq!(serde_json::to_value(o).ok(), Some(o.as_str().into()));
            assert_eq!(o.as_str().parse::<Origin>().ok(), Some(o));
        }
        assert_eq!(
            Origin::ALL.iter().map(|o| o.as_str()).collect::<Vec<_>>(),
            [
                "proxy",
                "replay",
                "crawl",
                "scan",
                "fuzz",
                "script",
                "import",
                "race",
                "minimise",
                "clearance-solve",
                "params-discover",
                "token-attack",
            ]
        );
    }

    #[test]
    fn unknown_is_originated() {
        assert_eq!(Provenance::default(), Provenance::Originated);
        assert_eq!(Provenance::Relayed.after_edit(), Provenance::Originated);
        assert_eq!(Provenance::Clearance.after_edit(), Provenance::Clearance);
        assert_eq!(
            Provenance::ClearanceSent.after_edit(),
            Provenance::ClearanceSent
        );
        assert!(Provenance::Clearance.is_clearance());
        assert!(Provenance::ClearanceSent.is_clearance());
        assert!(Provenance::Clearance.clearance_on_received());
        assert!(!Provenance::ClearanceSent.clearance_on_received());
        assert!(Provenance::ClearanceSent.clearance_on_sent());
        assert!(!Provenance::Clearance.is_relayed());
    }
}
