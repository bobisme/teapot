//! The site-map follower, as the engine runs it.
//!
//! Plan 6.6: a thread behind the writer that folds every completed flow
//! (proxy, replay, crawl, script, import) into `sitemap_nodes` and `params`
//! (`teapot_store::sitemap`, which holds the follower, the rules and the read
//! API), batch by batch from the `sitemap_state` watermark, never inside a
//! capture commit. This module starts it at engine start-up with the
//! project's lock, gives it the current store writer as its sink (so it
//! survives `proxy capture resume`, as the indexer does) and the scope in
//! force for the nodes' `in_scope`, reports its backlog in `proxy status`
//! (`pending.sitemap_backlog`), and stops it at teardown, before the
//! connections close; it resumes from its watermark at the next start.
//!
//! A follower that cannot start is logged and the engine runs on without a
//! site map (the backlog shows `null`); capture never depends on it.
//!
//! Owner: bn-2de1 (M4, notes/m4-layout.md).

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use teapot_api::registry::{Advice, AdviceLevel};
use teapot_core::scope::Scope;
use teapot_store::budget::CaptureHandle;
use teapot_store::index::{SubmitError, WriterLoad};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_store::sitemap::{
    Follower, FollowerConfig, FollowerStatus, Progress, SitemapReply, SitemapSink, SitemapWork,
};

use crate::gate::scope::ScopeSnapshot;

/// The engine's site-map follower: running, or not (it did not start, or
/// it was stopped).
#[derive(Debug, Default)]
pub struct Discovery {
    follower: Mutex<Option<Follower>>,
}

impl Discovery {
    /// Starts the follower over `project` under the held `lock`, sending its
    /// work to whichever store writer `capture` has, with `scope` for the
    /// nodes' `in_scope`. A failure is logged and the engine runs on without
    /// a site map.
    #[must_use]
    pub fn start(
        project: &ProjectDir,
        lock: &EngineLock,
        capture: CaptureHandle,
        scope: ScopeSnapshot,
    ) -> Self {
        let source = move || -> Option<Arc<Scope>> { Some(scope.current()) };
        match Follower::start(
            project,
            lock,
            CurrentWriter(capture),
            source,
            FollowerConfig::default(),
        ) {
            Ok(follower) => Self {
                follower: Mutex::new(Some(follower)),
            },
            Err(e) => {
                tracing::warn!(error = %e, "no site map: the site-map follower did not start");
                Self::default()
            }
        }
    }

    /// The follower's numbers, while it runs.
    #[must_use]
    pub fn status(&self) -> Option<FollowerStatus> {
        self.slot().as_ref().map(Follower::status)
    }

    /// Flows not in the site map yet (`pending.sitemap_backlog`), while the
    /// follower runs.
    #[must_use]
    pub fn backlog(&self) -> Option<u64> {
        self.status().map(|s| s.backlog_flows)
    }

    /// A handle to wait for the site map with (bn-1ohf), while the
    /// follower runs.
    #[must_use]
    pub fn progress(&self) -> Option<Progress> {
        self.slot().as_ref().map(Follower::progress)
    }

    /// Stops the follower and waits for it (a batch with the writer is
    /// applied, or not, whole). Idempotent.
    pub fn shutdown(&self) {
        let follower = self.slot().take();
        if let Some(follower) = follower {
            follower.shutdown();
        }
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Follower>> {
        self.follower.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How long a command waits for the site map to reach the flows it saw
/// when it started (bn-1ohf); the bound of a flow reference
/// ([`crate::commands::flows::REFERENCE_WAIT`]).
pub const SITEMAP_WAIT: Duration = Duration::from_secs(5);

/// The reason of the advice a site-map reader gives when the map was behind.
pub const SITEMAP_BEHIND: &str = "sitemap-behind";

/// The advice for a read of the site map that is behind (never a silent
/// stale answer): the words in the answer are from the map as it was.
/// `None` when the map had caught up.
#[must_use]
pub fn behind_advice(caught: &Caught) -> Option<Advice> {
    let why = match caught {
        Caught::Current => return None,
        Caught::Behind { watermark, target } => format!(
            "the site map had folded flows up to {watermark} of {target} within {} s: a word read from it (public, seen-only-as, check) may be out of date; run the command again once `teapot sitemap show` says current",
            SITEMAP_WAIT.as_secs()
        ),
        Caught::NoMap => "the site-map follower is not running, so the site map is not being filled: a word read from it (public, seen-only-as, check) may be out of date".to_owned(),
    };
    Some(Advice::new(AdviceLevel::Warn, SITEMAP_BEHIND, why))
}

/// How a wait for the site map ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caught {
    /// Every flow up to the target is folded.
    Current,
    /// The bound passed (or the follower ended) first.
    Behind {
        /// The follower's watermark when the wait ended.
        watermark: u64,
        /// The flow it was waited up to.
        target: u64,
    },
    /// No follower runs.
    NoMap,
}

/// Waits, at most `bound`, until the follower has folded every flow up to
/// `target`.
///
/// `target` is the newest flow written when the command started: the
/// condition the answer needs, as a flow reference waits for the writer
/// ([`crate::commands::flows::written`]); there is no sleep and no poll.
pub async fn caught_up(progress: Option<Progress>, target: u64, bound: Duration) -> Caught {
    let Some(progress) = progress else {
        return Caught::NoMap;
    };
    if let Some(cx) = Cx::current() {
        let waited = asupersync::time::timeout(cx.now(), bound, progress.reached(target)).await;
        if matches!(waited, Ok(true)) {
            return Caught::Current;
        }
    } else if progress.reached(target).await {
        return Caught::Current;
    }
    Caught::Behind {
        watermark: progress.watermark(),
        target,
    }
}

/// The one step `authz compare` and `authz matrix` share: waits for the
/// site map as [`caught_up`] does, and gives the advice to attach to the
/// answer when it was behind (`None` when it had caught up).
pub async fn behind_notice(
    progress: Option<Progress>,
    target: u64,
    bound: Duration,
) -> Option<Advice> {
    behind_advice(&caught_up(progress, target, bound).await)
}

/// The follower's sink: the current store writer, looked up per batch.
struct CurrentWriter(CaptureHandle);

impl SitemapSink for CurrentWriter {
    fn submit(&self, work: SitemapWork) -> Result<Receiver<SitemapReply>, SubmitError> {
        let sender = self.0.audit_sender().ok_or(SubmitError::WriterGone)?;
        SitemapSink::submit(&sender, work)
    }

    fn writer_load(&self) -> WriterLoad {
        self.0
            .audit_sender()
            .map_or(WriterLoad::Idle, |s| SitemapSink::writer_load(&s))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use teapot_lab::driver::Lab;
    use teapot_store::blob::BlobConfig;
    use teapot_store::writer::{Writer, WriterConfig, WriterJob};

    use super::*;

    /// bn-1ohf: with the store writer held in a job, the follower cannot
    /// apply anything, so the watermark stays at 0 and a wait for flow 1
    /// (newer than anything folded) is `Behind` after exactly
    /// [`SITEMAP_WAIT`] of virtual time, with advice that says so; a wait
    /// for what is already folded (flow 0) passes at once; with no follower
    /// the answer says there is no map.
    #[test]
    fn a_held_follower_ends_the_wait_at_the_bound_with_advice_and_a_current_one_does_not() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let writer = Writer::start(
            &dir,
            &acquired.lock,
            WriterConfig::default(),
            BlobConfig::default(),
        )
        .expect("writer");
        let (started_tx, started) = mpsc::channel::<()>();
        let (release, held) = mpsc::channel::<()>();
        writer
            .request_job(WriterJob::no_flow_change(move |_, _| {
                let _ = started_tx.send(());
                // A hang guard, not a bound.
                let _ = held.recv_timeout(Duration::from_secs(60));
            }))
            .map_err(|(e, _)| e)
            .expect("hold the writer");
        started.recv().expect("the writer is held");
        let follower = Follower::start(
            &dir,
            &acquired.lock,
            writer.sender(),
            || -> Option<Arc<Scope>> { None },
            FollowerConfig::default(),
        )
        .expect("follower");
        let progress = follower.progress();

        let behind = Lab::new("site map held").run(11, {
            let progress = progress.clone();
            move |_cx| async move { caught_up(Some(progress), 1, SITEMAP_WAIT).await }
        });
        assert_eq!(
            behind.output,
            Caught::Behind {
                watermark: 0,
                target: 1
            }
        );
        assert!(
            behind.report.now_nanos >= u64::try_from(SITEMAP_WAIT.as_nanos()).unwrap_or(u64::MAX),
            "it waited the whole bound: {:?}",
            behind.report.now_nanos
        );
        let advice = behind_advice(&behind.output).expect("advice");
        assert_eq!(advice.kind, SITEMAP_BEHIND);
        assert_eq!(advice.level, AdviceLevel::Warn);
        assert!(
            advice.message.contains("0 of 1") && advice.message.contains("within 5 s"),
            "{}",
            advice.message
        );

        // The step compare and matrix share: advice at the bound, none when
        // the map is current.
        let notice = Lab::new("site map held, notice").run(14, {
            let progress = progress.clone();
            move |_cx| async move { behind_notice(Some(progress), 1, SITEMAP_WAIT).await }
        });
        assert_eq!(notice.output, Some(advice));
        let current_notice = Lab::new("site map current, notice").run(15, {
            let progress = progress.clone();
            move |_cx| async move { behind_notice(Some(progress), 0, SITEMAP_WAIT).await }
        });
        assert_eq!(current_notice.output, None);

        let current = Lab::new("site map current").run(12, move |_cx| async move {
            caught_up(Some(progress), 0, SITEMAP_WAIT).await
        });
        assert_eq!(current.output, Caught::Current);
        assert!(behind_advice(&current.output).is_none());

        // No follower: the words are the map's as it is, and it says so.
        let none = Lab::new("no site map").run(13, move |_cx| async move {
            caught_up(None, 5, SITEMAP_WAIT).await
        });
        assert_eq!(none.output, Caught::NoMap);
        assert_eq!(
            behind_advice(&none.output).map(|a| a.kind),
            Some(SITEMAP_BEHIND.into())
        );

        drop(release);
        follower.shutdown();
        writer.shutdown().expect("writer");
    }
}
