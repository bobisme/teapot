//! A job's region.
//!
//! Plan 5.4: every task of the job is spawned in it, so
//! `StopController::stop_job` and `jobs stop` cancel its sockets at once;
//! completions that arrive after the cancel are dropped by operation id.
//!
//! [`JobRegion`] is an owned child region (asupersync `ChildRegion`)
//! opened under the `Cx` that starts the job. The job's stop (any stop
//! that reaches its life ticket, its time budget, its end) calls
//! [`JobRegion::cancel`], which only enqueues the cancel (it never
//! blocks, so it may run from inside a stop), and then drops the handle,
//! which asks the runtime to close the region. Tasks spawned after that
//! are refused. A task that must report something once cancelled checks
//! `cx.is_cancel_requested()` after each await (asupersync's sleep and
//! I/O complete early on a cancel).
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).

use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use asupersync::Cx;
use asupersync::cx::{ChildRegion, ChildRegionError, ChildRegionSpec};
use asupersync::runtime::{SpawnError, TaskHandle};
use asupersync::types::CancelReason;

/// A job's region (module docs). Shared by the job's handle and its stop
/// callback.
#[derive(Debug)]
pub struct JobRegion {
    region: Mutex<Option<ChildRegion>>,
}

/// A task could not be spawned in the job's region.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegionError {
    /// The job ended (stopped, finished): its region is closed.
    #[error("the job has ended; nothing more runs in it")]
    Closed,
    /// The runtime refused the spawn or the region.
    #[error("the job's region refused the task: {0}")]
    Runtime(String),
}

impl JobRegion {
    /// Opens a child region under `cx`. The region lives as long as `cx`'s
    /// own region: a job that outlives its command opens it from a task
    /// spawned on the engine runtime.
    ///
    /// # Errors
    ///
    /// The runtime's refusal (no runtime, the parent is closing).
    pub async fn open(cx: &Cx) -> Result<Self, ChildRegionError> {
        let region = cx.open_child_region(ChildRegionSpec::inherit()).await?;
        Ok(Self {
            region: Mutex::new(Some(region)),
        })
    }

    fn slot(&self) -> MutexGuard<'_, Option<ChildRegion>> {
        self.region.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Spawns `f` in the region.
    ///
    /// # Errors
    ///
    /// [`RegionError::Closed`] once the job ended, or the runtime's refusal.
    pub fn spawn<F, Fut>(&self, f: F) -> Result<TaskHandle<Fut::Output>, RegionError>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        // The region's `Cx` is cloned out, so the lock is not held over the
        // spawn.
        let cx = self
            .slot()
            .as_ref()
            .map(|region| region.cx().clone())
            .ok_or(RegionError::Closed)?;
        cx.spawn(f)
            .map_err(|e: SpawnError| RegionError::Runtime(format!("{e:?}")))
    }

    /// Cancels every task of the region and lets it close (module docs).
    /// Never blocks; later calls do nothing.
    pub fn cancel(&self, why: &'static str) {
        let region = self.slot().take();
        if let Some(region) = region {
            if let Err(e) = region.cancel(CancelReason::user(why)) {
                tracing::debug!(error = %e, "a job region was already gone");
            }
            // Dropping the handle asks the runtime to close the region.
            drop(region);
        }
    }

    /// Whether the region is still open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.slot().is_some()
    }
}
