//! Noise classification at capture in the engine (plan 4, 6.6; bn-272e).
//!
//! The store's writer classifies each flow as it records the flow's heads
//! (`teapot_store::writer::noise`); this module is the classifier the engine
//! gives it: the bundled list plus the `[noise]` section of `config.toml`
//! ([`teapot_core::noise::NoiseRules`]) and the scope in force
//! ([`crate::gate::scope::ScopeSnapshot`]), so that traffic to the target is
//! never noise (unless the person's own `extra` entry says so).
//!
//! # Where it is wired
//!
//! `engine.rs` builds one [`EngineNoise`] after start-up recovery, runs
//! [`teapot_store::writer::noise::backfill`] with it (flows written before
//! schema version 4 get their class once, under the engine lock and before
//! the writer starts), and puts a second one, over the live scope snapshot,
//! in the capture supervisor's `NoiseSlot`. Every writer the supervisor starts
//! (a resume after a failed disk, too) uses it.
//!
//! # Cost
//!
//! The scope is looked up only for a flow the rules class `telemetry` or
//! `browser`, which scope can overturn; every other flow (nearly all of them)
//! costs the rules alone: a few hash probes (`teapot_core::noise`).
//!
//! Owner: bn-272e.

use teapot_core::filter::eval::FlowContext;
use teapot_core::flow::Flow;
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_core::noise::{NoiseClass, NoiseInput, NoiseRules, NoiseSource};

use crate::gate::scope::ScopeSnapshot;

/// The engine's noise classifier: rules and scope.
#[derive(Debug, Clone)]
pub struct EngineNoise {
    rules: NoiseRules,
    scope: ScopeSnapshot,
}

impl EngineNoise {
    /// Rules from `[noise]`, over the scope in `scope` (read at each call, so
    /// a `scope add` takes effect on the next flow).
    #[must_use]
    pub const fn new(rules: NoiseRules, scope: ScopeSnapshot) -> Self {
        Self { rules, scope }
    }

    fn in_scope(&self, host: &str) -> bool {
        let scope = self.scope.current();
        if scope.is_empty() {
            return false;
        }
        canonicalize_server_name(host.as_bytes()).is_ok_and(|host| scope.covers_host(&host))
    }
}

impl NoiseSource for EngineNoise {
    fn classify(&self, input: &NoiseInput<'_>) -> NoiseClass {
        let class = self.rules.classify(&NoiseInput {
            in_scope: false,
            ..*input
        });
        // Scope can only turn the bundled list's guess into `none`; static
        // and none are final, and a user's `extra` entry is checked again
        // with the scope in hand.
        if matches!(class, NoiseClass::Telemetry | NoiseClass::Browser)
            && let Some(host) = input.host
            && self.in_scope(host)
        {
            return self.rules.classify(&NoiseInput {
                in_scope: true,
                ..*input
            });
        }
        class
    }
}

/// The context a stage matches filters in.
///
/// `noise:` and `is:noise` are answered by classifying the flow in hand (it is
/// not stored yet); everything else is the default. With no source it reads
/// the class on the flow. A stage wraps it in `ScopedContext` for `in:scope`.
#[derive(Clone, Copy)]
pub struct FlowNoise<'a>(pub Option<&'a dyn NoiseSource>);

impl FlowContext for FlowNoise<'_> {
    fn noise(&self, flow: &Flow) -> NoiseClass {
        self.0.map_or(flow.annotations.noise, |source| {
            source.classify(&NoiseInput::from_flow(flow))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::noise::ExtraSpec;
    use teapot_core::scope::{Scope, ScopeEntry};

    fn scope(entries: &[&str]) -> ScopeSnapshot {
        let mut scope = Scope::default();
        for e in entries {
            scope
                .add(ScopeEntry::parse(e).expect("entry"))
                .expect("add");
        }
        ScopeSnapshot::new(scope)
    }

    fn ask(noise: &EngineNoise, method: &str, host: &str, path: &str) -> NoiseClass {
        noise.classify(&NoiseInput {
            method: Some(method),
            host: Some(host),
            path: Some(path),
            ..NoiseInput::default()
        })
    }

    #[test]
    fn a_target_is_never_noise_and_the_scope_is_read_live() {
        let snapshot = scope(&[]);
        let noise = EngineNoise::new(NoiseRules::default(), snapshot.clone());
        assert_eq!(
            ask(&noise, "POST", "api.segment.io", "/v1/t"),
            NoiseClass::Telemetry
        );
        // The target is the analytics host itself.
        snapshot.replace({
            let mut s = Scope::default();
            s.add(ScopeEntry::parse("api.segment.io").expect("entry"))
                .expect("add");
            s
        });
        assert_eq!(
            ask(&noise, "POST", "api.segment.io", "/v1/t"),
            NoiseClass::None
        );
        assert_eq!(
            ask(&noise, "GET", "api.segment.io", "/logo.png"),
            NoiseClass::Static
        );
        // Other hosts are unaffected.
        assert_eq!(
            ask(&noise, "GET", "clients2.google.com", "/time/1/current"),
            NoiseClass::Browser
        );
        // A host that is not a valid name is not in scope, and not a panic.
        assert_eq!(ask(&noise, "GET", "bad host", "/"), NoiseClass::None);
    }

    #[test]
    fn a_users_extra_entry_beats_scope() {
        let rules = NoiseRules::new(
            &[ExtraSpec {
                host: Some("metrics.target.test".to_owned()),
                path: None,
                class: NoiseClass::Telemetry,
            }],
            &[],
        )
        .expect("rules");
        let noise = EngineNoise::new(rules, scope(&["*.target.test"]));
        assert_eq!(
            ask(&noise, "POST", "metrics.target.test", "/m"),
            NoiseClass::Telemetry
        );
        assert_eq!(
            ask(&noise, "POST", "app.target.test", "/m"),
            NoiseClass::None
        );
    }
}
