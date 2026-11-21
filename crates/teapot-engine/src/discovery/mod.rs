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

use teapot_core::scope::Scope;
use teapot_store::budget::CaptureHandle;
use teapot_store::index::{SubmitError, WriterLoad};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_store::sitemap::{
    Follower, FollowerConfig, FollowerStatus, SitemapReply, SitemapSink, SitemapWork,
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
