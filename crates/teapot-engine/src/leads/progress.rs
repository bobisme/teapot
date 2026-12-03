//! How far the lead rules have run, and the wait of `leads list --wait`
//! (bn-3li3).
//!
//! A lead is raised by a follower after its flow is stored, so a `leads
//! list` made just after a page was browsed can come before the rules have
//! run on it. [`caught_up`] waits, by notification and within a bound,
//! until every stage a lead depends on has passed every flow that was
//! stored when the command arrived; [`look`] says, without waiting, whether
//! they have.
//!
//! # The stages
//!
//! In the order a flow goes through them:
//!
//! | [`Stage`] | Position | Owner |
//! |---|---|---|
//! | `Writer` | every record the writers had accepted is committed | `commands::flows::written_within` (`committed_so_far`) |
//! | `Passive` | [`Positions::passive`]: every flow at or below it had every Lua lead rule run and its leads committed | `checks::passive` (`publish`, in its follower) |
//! | `SiteMap` | the site map's watermark: every flow at or below it is folded | `teapot_store::sitemap` (its follower thread; [`Progress`]) |
//! | `Cross` | [`Positions::cross`]: [`super::cross::Cross::settled`], never past the site map's watermark | `leads::cross`, run by the passive follower after each pass |
//!
//! The target is the newest flow id the store holds once the writer stage
//! has passed.
//!
//! # Never hangs
//!
//! The wait ends at its bound, and before it when nothing can move a
//! position: the passive follower ended (a stop, a shutdown, it failed to
//! start: [`RulesProgress::end`]), capture is not capturing (the follower
//! waits: [`Positions::paused`]), or the site map has no follower. It holds
//! no lock while it waits: each look takes the positions' mutex for a copy
//! and lets it go before awaiting the [`Notify`]. A wait whose future is
//! dropped (its caller went away: the registry drops the command) leaves
//! nothing registered: a `Notified` deregisters on drop.
//!
//! Owner: bn-3li3.

use std::fmt::Write as _;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use teapot_api::registry::CommandLine;

use asupersync::Cx;
use asupersync::sync::Notify;
use teapot_api::registry::{Advice, AdviceLevel};
use teapot_store::sitemap::Progress;

/// The advice of a list made while the lead rules were behind (no
/// `--wait`).
pub const RULES_RUNNING: &str = "lead-rules-running";

/// The advice of `leads list --wait` that reached its bound first.
pub const RULES_BEHIND: &str = "lead-rules-behind";

/// The advice of a list made while flows are newer than the lead rules
/// have reached and nothing runs them (no engine, the follower stopped,
/// capture paused, no site map).
pub const RULES_NOT_RUNNING: &str = "lead-rules-not-running";

/// A stage a lead depends on, in the order a flow goes through them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The store writer: the captured flows are committed.
    Writer,
    /// The passive follower: the per-flow (Lua) lead rules.
    Passive,
    /// The site map's fold.
    SiteMap,
    /// The cross-flow lead rules' walk and raise.
    Cross,
}

impl Stage {
    /// The stage in words, for advice.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Writer => "the store writer",
            Self::Passive => "the per-flow lead rules",
            Self::SiteMap => "the site map",
            Self::Cross => "the cross-flow lead rules",
        }
    }
}

/// The positions the passive follower publishes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Positions {
    /// Every flow at or below this had every per-flow lead rule run.
    pub passive: u64,
    /// Every flow at or below this had the cross-flow rules' pass
    /// ([`super::cross::Cross::settled`]).
    pub cross: u64,
    /// The follower waits for capture: nothing moves until it resumes.
    pub paused: bool,
    /// The follower has ended (or never started): nothing moves again.
    pub ended: bool,
}

#[derive(Debug, Default)]
struct Inner {
    positions: Mutex<Positions>,
    notify: Notify,
}

/// The lead rules' positions, shared by the passive follower (which moves
/// them) and the commands that wait on them. Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct RulesProgress(Arc<Inner>);

impl RulesProgress {
    /// Positions at 0, not ended.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of the positions.
    #[must_use]
    pub fn positions(&self) -> Positions {
        *self
            .0
            .positions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the positions and wakes every waiter when they changed. The
    /// lock is let go before the wake.
    fn update(&self, f: impl FnOnce(&mut Positions)) {
        let changed = {
            let mut p = self
                .0
                .positions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let before = *p;
            f(&mut p);
            *p != before
        };
        if changed {
            self.0.notify.notify_waiters();
        }
    }

    /// The per-flow rules have run on every flow up to `flow`; the
    /// follower is not waiting for capture.
    pub fn passive_reached(&self, flow: u64) {
        self.update(|p| {
            p.passive = p.passive.max(flow);
            p.paused = false;
        });
    }

    /// The cross-flow rules have had their pass on every flow up to `flow`.
    pub fn cross_reached(&self, flow: u64) {
        self.update(|p| p.cross = p.cross.max(flow));
    }

    /// The follower waits for capture (true) or goes on (false).
    pub fn set_paused(&self, paused: bool) {
        self.update(|p| p.paused = paused);
    }

    /// The follower has ended: no position moves again. Idempotent.
    pub fn end(&self) {
        self.update(|p| p.ended = true);
    }

    /// Resolves to true once `done` holds for the positions, or to false
    /// once nothing can move them (the follower ended or waits for
    /// capture). No bound of its own: the caller bounds it.
    pub async fn until(&self, done: impl Fn(&Positions) -> bool) -> bool {
        loop {
            let mut notified = pin!(self.0.notify.notified());
            notified.as_mut().enable();
            let p = self.positions();
            if done(&p) {
                return true;
            }
            if p.ended || p.paused {
                return false;
            }
            notified.await;
        }
    }
}

/// The site map, as a stage of the wait: [`Progress`] in the engine.
pub trait SiteMapStage: Send + Sync {
    /// Every flow at or below this is folded.
    fn watermark(&self) -> u64;
    /// Resolves to true once the watermark is at or above `flow`, or to
    /// false when the follower ended first.
    fn reached(&self, flow: u64) -> impl Future<Output = bool> + Send;
}

impl SiteMapStage for Progress {
    fn watermark(&self) -> u64 {
        Self::watermark(self)
    }

    fn reached(&self, flow: u64) -> impl Future<Output = bool> + Send {
        Self::reached(self, flow)
    }
}

/// Why the rules are behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// They are running (a list made without `--wait`).
    Running,
    /// `--wait` reached its bound first.
    Bound(Duration),
    /// No engine runs: nothing runs the rules.
    NoEngine,
    /// The passive follower has ended.
    Stopped,
    /// Capture is not capturing: the follower waits.
    Paused,
    /// The site map has no follower: the cross-flow rules cannot run.
    NoMap,
}

/// The rules were behind the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Behind {
    /// The newest flow stored when the command arrived.
    pub target: u64,
    /// The position of the stage furthest behind.
    pub reached: u64,
    /// The first stage, in order, that had not reached the target.
    pub stage: Stage,
    /// Why.
    pub why: Why,
}

impl Behind {
    /// Flows the rules have not run on yet.
    #[must_use]
    pub const fn flows(&self) -> u64 {
        self.target.saturating_sub(self.reached)
    }
}

/// What a look at the rules found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caught {
    /// Every stage has passed every flow up to the target.
    Current,
    /// A stage had not.
    Behind(Behind),
}

/// The stage furthest behind `target` of these positions, `None` when all
/// have reached it.
fn behind_of(target: u64, passive: u64, map: Option<u64>, cross: u64, why: Why) -> Caught {
    let map = map.unwrap_or(0);
    let stages = [
        (Stage::Passive, passive),
        (Stage::SiteMap, map),
        (Stage::Cross, cross),
    ];
    let Some(&(stage, _)) = stages.iter().find(|(_, at)| *at < target) else {
        return Caught::Current;
    };
    let reached = stages.iter().map(|(_, at)| *at).min().unwrap_or(0);
    Caught::Behind(Behind {
        target,
        reached,
        stage,
        why,
    })
}

/// Without waiting: whether the rules have passed `target`, from the
/// positions as they are.
#[must_use]
pub fn look<M: SiteMapStage>(rules: &RulesProgress, map: Option<&M>, target: u64) -> Caught {
    let p = rules.positions();
    let watermark = map.map(SiteMapStage::watermark);
    let why = if p.ended {
        Why::Stopped
    } else if p.paused {
        Why::Paused
    } else if map.is_none() {
        Why::NoMap
    } else {
        Why::Running
    };
    behind_of(target, p.passive, watermark, p.cross, why)
}

/// With no engine: the positions the store recorded (the passive
/// follower's and the site map's watermarks). Nothing moves them.
#[must_use]
pub const fn offline(passive: u64, map: u64, target: u64) -> Caught {
    let (stage, reached) = if passive < target {
        (Stage::Passive, if map < passive { map } else { passive })
    } else if map < target {
        (Stage::SiteMap, map)
    } else {
        return Caught::Current;
    };
    Caught::Behind(Behind {
        target,
        reached,
        stage,
        why: Why::NoEngine,
    })
}

/// Waits, at most `bound`, until every stage has passed the newest flow
/// stored when the command arrived (module docs).
///
/// `committed` is the writer stage (it resolves once the writers committed
/// what they had accepted when it was made); `target` then reads the newest
/// flow id (`None` when the store cannot be read: there is nothing to wait
/// for that this could name, and the answer is [`Caught::Current`]).
pub async fn caught_up<M: SiteMapStage>(
    committed: impl Future<Output = ()> + Send,
    target: impl FnOnce() -> Option<u64> + Send,
    rules: &RulesProgress,
    map: Option<&M>,
    bound: Duration,
) -> Caught {
    let mut read: Option<u64> = None;
    let mut stage = Stage::Writer;
    let all = async {
        committed.await;
        let Some(t) = target() else { return Ok(()) };
        read = Some(t);
        stage = Stage::Passive;
        if !rules.until(|p| p.passive >= t).await {
            return Err(why_ended(rules));
        }
        stage = Stage::SiteMap;
        match map {
            Some(map) if map.reached(t).await => {}
            _ => return Err(Why::NoMap),
        }
        stage = Stage::Cross;
        if !rules.until(|p| p.cross >= t).await {
            return Err(why_ended(rules));
        }
        Ok(())
    };
    let outcome = match Cx::current() {
        Some(cx) => asupersync::time::timeout(cx.now(), bound, all).await.ok(),
        None => Some(all.await),
    };
    // The future is gone, and its borrows of `read` and `stage` with it.
    let why = match outcome {
        Some(Ok(())) => return Caught::Current,
        Some(Err(why)) => why,
        None => Why::Bound(bound),
    };
    let Some(target) = read else {
        // The writer stage: the target was never read.
        return Caught::Behind(Behind {
            target: 0,
            reached: 0,
            stage: Stage::Writer,
            why,
        });
    };
    let p = rules.positions();
    match behind_of(
        target,
        p.passive,
        map.map(SiteMapStage::watermark),
        p.cross,
        why,
    ) {
        // Every position moved past the target as the wait ended.
        Caught::Current => Caught::Current,
        Caught::Behind(b) => Caught::Behind(Behind { stage, ..b }),
    }
}

fn why_ended(rules: &RulesProgress) -> Why {
    if rules.positions().ended {
        Why::Stopped
    } else {
        Why::Paused
    }
}

fn flows_text(n: u64) -> String {
    if n == 1 {
        "1 flow".to_owned()
    } else {
        format!("{n} flows")
    }
}

/// The advice for rules that were `behind`; `wait` is the `leads list
/// --wait` line that waits for them (with the caller's filters).
#[must_use]
pub fn advice(behind: &Behind, wait: &CommandLine) -> Advice {
    let n = flows_text(behind.flows());
    match behind.why {
        Why::Running => Advice::new(
            AdviceLevel::Warn,
            RULES_RUNNING,
            format!("lead rules are still running on {n}"),
        )
        .with_command(wait.clone()),
        Why::Bound(bound) => {
            let mut message = if behind.stage == Stage::Writer {
                format!(
                    "the store writer had not committed the flows already captured after {} s",
                    bound.as_secs()
                )
            } else {
                format!(
                    "the lead rules were still {n} behind after {} s ({} had not reached flow {})",
                    bound.as_secs(),
                    behind.stage.words(),
                    behind.target
                )
            };
            let _ = write!(message, ": the list holds the leads raised so far");
            Advice::new(AdviceLevel::Warn, RULES_BEHIND, message).with_command(wait.clone())
        }
        Why::NoEngine => Advice::new(
            AdviceLevel::Warn,
            RULES_NOT_RUNNING,
            format!(
                "no engine is running, so no lead rule is running: the lead rules have not run on {n}; they run when an engine starts"
            ),
        )
        .with_command("teapot proxy start"),
        Why::Stopped => Advice::new(
            AdviceLevel::Warn,
            RULES_NOT_RUNNING,
            format!("the lead rules are not running (the passive follower has stopped): {n} have not been through them"),
        )
        .with_command("teapot doctor"),
        Why::Paused => Advice::new(
            AdviceLevel::Warn,
            RULES_NOT_RUNNING,
            format!("capture is not running, so the lead rules wait for it: {n} have not been through them"),
        )
        .with_command("teapot proxy capture resume"),
        Why::NoMap => Advice::new(
            AdviceLevel::Warn,
            RULES_NOT_RUNNING,
            format!("the site-map follower is not running, so the cross-flow lead rules cannot run: {n} have not been through them"),
        )
        .with_command("teapot doctor"),
    }
}

/// Whether the rules may still catch up on their own, so `leads list
/// --wait` is the next thing to run.
#[must_use]
pub const fn may_catch_up(behind: &Behind) -> bool {
    matches!(behind.why, Why::Running | Why::Bound(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stage_furthest_behind_names_the_first_one_and_the_lowest_position() {
        assert_eq!(behind_of(5, 5, Some(5), 5, Why::Running), Caught::Current);
        let Caught::Behind(b) = behind_of(9, 9, Some(4), 2, Why::Running) else {
            panic!("behind")
        };
        assert_eq!((b.stage, b.reached, b.flows()), (Stage::SiteMap, 2, 7));
        let Caught::Behind(b) = behind_of(3, 3, None, 3, Why::NoMap) else {
            panic!("behind")
        };
        assert_eq!((b.stage, b.reached), (Stage::SiteMap, 0));
    }

    #[test]
    fn offline_is_behind_only_when_a_stored_position_is() {
        assert_eq!(offline(4, 4, 4), Caught::Current);
        let Caught::Behind(b) = offline(2, 3, 4) else {
            panic!("behind")
        };
        assert_eq!(
            (b.stage, b.reached, b.why),
            (Stage::Passive, 2, Why::NoEngine)
        );
        let Caught::Behind(b) = offline(4, 1, 4) else {
            panic!("behind")
        };
        assert_eq!((b.stage, b.reached), (Stage::SiteMap, 1));
    }

    #[test]
    fn the_advice_words_and_counts() {
        let b = |why| Behind {
            target: 7,
            reached: 4,
            stage: Stage::Passive,
            why,
        };
        let a = advice(
            &b(Why::Running),
            &CommandLine::fixed("teapot leads list --wait"),
        );
        assert_eq!(a.kind, RULES_RUNNING);
        assert_eq!(a.message, "lead rules are still running on 3 flows");
        assert_eq!(a.command.as_deref(), Some("teapot leads list --wait"));
        let a = advice(
            &b(Why::Bound(Duration::from_secs(30))),
            &CommandLine::fixed("teapot leads list --wait"),
        );
        assert_eq!(a.kind, RULES_BEHIND);
        assert!(
            a.message.contains("3 flows behind after 30 s"),
            "{}",
            a.message
        );
        let a = advice(
            &Behind {
                reached: 6,
                ..b(Why::NoEngine)
            },
            &CommandLine::fixed("x"),
        );
        assert_eq!(a.kind, RULES_NOT_RUNNING);
        assert!(a.message.contains("not run on 1 flow;"), "{}", a.message);
        assert_eq!(a.command.as_deref(), Some("teapot proxy start"));
        assert!(may_catch_up(&b(Why::Running)));
        assert!(!may_catch_up(&b(Why::Paused)));
    }
}
