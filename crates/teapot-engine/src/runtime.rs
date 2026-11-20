//! Runtime bootstrap.
//!
//! Multi-thread asupersync runtime with an explicit worker count (asupersync
//! 0.6.2 defaults to a fixed 4 whatever the machine). Start-up fails if the
//! reactor is the timer fallback: asupersync falls back silently to re-polling
//! every millisecond when the platform reactor cannot start, and nothing but
//! `io_reactor_capability_snapshot().backend()` tells the two apart (spike 1:
//! not the epoll fd in `/proc`, not throughput, not logs).
//!
//! [`check_reactor`] is the decision, kept separate from the runtime so it can
//! be tested for every backend; [`ReactorReport`] is what `teapot doctor`
//! (bn-2sw) and `proxy status` (bn-1du, bn-6vy) show.
//!
//! Owner: bn-1kw. The reactor check is reused by bn-2sw (doctor) and bn-1du
//! (status).

use asupersync::runtime::reactor::IoReactorBackend;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use serde::Serialize;

/// How to build the runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeSettings {
    /// Worker threads; at least 1.
    pub workers: usize,
    /// Start the platform reactor (epoll on Linux). Always true in
    /// production; false only to test the refusal of the fallback.
    pub platform_reactor: bool,
}

impl RuntimeSettings {
    /// `workers` worker threads with the platform reactor.
    #[must_use]
    pub const fn new(workers: usize) -> Self {
        Self {
            workers,
            platform_reactor: true,
        }
    }
}

/// The reactor the runtime chose, for reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReactorReport {
    /// `epoll`, `io_uring`, `unavailable`, ... (`IoReactorBackend::as_str`).
    pub backend: &'static str,
    /// Why `io_uring` was not chosen, as asupersync reports it.
    /// `FeatureDisabled` only means the `io-uring` feature is not compiled
    /// in; epoll is the intended backend.
    pub selection_fallback: Option<String>,
    /// What teapot makes of it.
    pub verdict: ReactorVerdict,
}

/// teapot's verdict on a reactor backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReactorVerdict {
    /// A readiness reactor: epoll or `io_uring`.
    Ready,
    /// Something teapot was not tested on (kqueue, IOCP, an injected
    /// reactor). Runs, with a warning.
    Untested,
}

/// The runtime could not be built or is not fit to run the engine.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    /// Zero workers were asked for.
    #[error("the runtime needs at least one worker thread")]
    NoWorkers,
    /// asupersync refused to build the runtime.
    #[error("cannot build the async runtime: {0}")]
    Build(String),
    /// The platform reactor did not start and asupersync fell back to
    /// polling on a timer. Everything would work, slower and with 1 ms of
    /// added latency per wake, and nothing would say so; teapot refuses.
    #[error(
        "the I/O reactor is the timer fallback (backend `unavailable`, selection fallback {selection_fallback}); \
         teapot will not run on it. The platform reactor (epoll) could not start: check that this \
         system allows epoll, and run `teapot doctor`"
    )]
    FallbackReactor {
        /// asupersync's selection fallback reason, as text.
        selection_fallback: String,
    },
}

/// The decision: `Unavailable` (the timer fallback) is refused, epoll and
/// `io_uring` are ready, anything else runs with a warning.
///
/// # Errors
///
/// [`RuntimeError::FallbackReactor`] for [`IoReactorBackend::Unavailable`].
pub fn check_reactor(
    backend: IoReactorBackend,
    selection_fallback: Option<String>,
) -> Result<ReactorReport, RuntimeError> {
    let verdict = match backend {
        IoReactorBackend::Unavailable => {
            return Err(RuntimeError::FallbackReactor {
                selection_fallback: selection_fallback.unwrap_or_else(|| "none".to_owned()),
            });
        }
        IoReactorBackend::Epoll | IoReactorBackend::IoUring => ReactorVerdict::Ready,
        IoReactorBackend::Kqueue
        | IoReactorBackend::Iocp
        | IoReactorBackend::Browser
        | IoReactorBackend::Injected => ReactorVerdict::Untested,
    };
    Ok(ReactorReport {
        backend: backend.as_str(),
        selection_fallback,
        verdict,
    })
}

/// The reactor report of a built runtime.
///
/// # Errors
///
/// As [`check_reactor`].
pub fn reactor_report(runtime: &Runtime) -> Result<ReactorReport, RuntimeError> {
    let snapshot = runtime.io_reactor_capability_snapshot();
    check_reactor(
        snapshot.backend(),
        snapshot.selection_fallback().map(|r| format!("{r:?}")),
    )
}

/// A built runtime that passed the reactor check.
pub struct EngineRuntime {
    /// The runtime.
    pub runtime: Runtime,
    /// Worker threads it was built with.
    pub workers: usize,
    /// Its reactor.
    pub reactor: ReactorReport,
}

/// What `proxy status` and the start-up summary show about the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeReport {
    /// Worker threads.
    pub workers: usize,
    /// The reactor.
    pub reactor: ReactorReport,
}

impl std::fmt::Debug for EngineRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineRuntime")
            .field("workers", &self.workers)
            .field("reactor", &self.reactor)
            .finish_non_exhaustive()
    }
}

impl EngineRuntime {
    /// The report for status and the start-up summary.
    #[must_use]
    pub fn report(&self) -> RuntimeReport {
        RuntimeReport {
            workers: self.workers,
            reactor: self.reactor.clone(),
        }
    }
}

/// Builds the multi-thread runtime with exactly `settings.workers` workers and
/// checks its reactor.
///
/// # Errors
///
/// [`RuntimeError::NoWorkers`], [`RuntimeError::Build`], or
/// [`RuntimeError::FallbackReactor`] (the runtime is dropped, so its threads
/// stop, before this returns).
pub fn build(settings: RuntimeSettings) -> Result<EngineRuntime, RuntimeError> {
    if settings.workers == 0 {
        return Err(RuntimeError::NoWorkers);
    }
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(settings.workers)
        .thread_name_prefix("teapot-worker")
        .enable_platform_reactor(settings.platform_reactor)
        .build()
        .map_err(|e| RuntimeError::Build(e.to_string()))?;
    let reactor = reactor_report(&runtime)?;
    Ok(EngineRuntime {
        runtime,
        workers: settings.workers,
        reactor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timer_fallback_is_refused() {
        let err = check_reactor(IoReactorBackend::Unavailable, None).expect_err("refused");
        assert!(matches!(err, RuntimeError::FallbackReactor { .. }));
        assert!(err.to_string().contains("timer fallback"), "{err}");
    }

    #[test]
    fn epoll_and_io_uring_are_ready_and_the_rest_untested() {
        for backend in [IoReactorBackend::Epoll, IoReactorBackend::IoUring] {
            let report = check_reactor(backend, Some("FeatureDisabled".to_owned())).expect("ok");
            assert_eq!(report.verdict, ReactorVerdict::Ready);
            assert_eq!(report.backend, backend.as_str());
        }
        for backend in [
            IoReactorBackend::Kqueue,
            IoReactorBackend::Iocp,
            IoReactorBackend::Browser,
            IoReactorBackend::Injected,
        ] {
            assert_eq!(
                check_reactor(backend, None).expect("runs").verdict,
                ReactorVerdict::Untested
            );
        }
    }

    #[test]
    fn a_runtime_without_the_platform_reactor_is_refused() {
        let err = build(RuntimeSettings {
            workers: 1,
            platform_reactor: false,
        })
        .expect_err("fallback");
        assert!(matches!(err, RuntimeError::FallbackReactor { .. }), "{err}");
    }

    #[test]
    fn a_real_runtime_has_a_real_reactor_and_the_asked_workers() {
        let rt = build(RuntimeSettings::new(2)).expect("runtime");
        assert_eq!(rt.workers, 2);
        assert_eq!(rt.reactor.verdict, ReactorVerdict::Ready);
        assert!(matches!(
            build(RuntimeSettings::new(0)),
            Err(RuntimeError::NoWorkers)
        ));
    }
}
