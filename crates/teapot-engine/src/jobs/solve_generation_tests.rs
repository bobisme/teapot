//! bn-14ag: which solve identity lets a request past a count stop.
//!
//! The lab suite (`tests/lab/m6_clearance_solve_stop.rs`) runs the real
//! solve listener against the testbed. These cases pin the identity rule
//! itself, with references no public path can build: another job's
//! generation on this job's reference, and a generation number that the
//! host reopened past.
use std::sync::Arc;

use serde_json::json;
use teapot_lab::driver::Lab;
use teapot_store::config::jobs::JobLimits;

use super::{
    AdmitError, HOST_BLOCKED, JobRecords, JobRef, JobSpec, Jobs, JobsParts, MemoryRecords,
    RequestTarget,
};
use crate::allocator::Allocator;
use crate::challenge::Blocked;
use crate::clock::{Clock, SharedClock};
use crate::gate::load;
use crate::gate::window::{RequestTime, Window};
use crate::gate::{GateSettings, RelayPolicy};
use crate::stop::StopController;

const HOST: &str = "app.example.test";
const OTHER: &str = "cdn.example.test";

#[derive(Debug)]
struct FixedClock;

impl Clock for FixedClock {
    fn now_utc(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(0).expect("fixed timestamp")
    }

    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

fn jobs() -> Jobs {
    let clock: SharedClock = Arc::new(FixedClock);
    let gate = load::open(
        None,
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let stop = StopController::new(gate.clone(), clock.clone());
    let window = Window::new(
        gate.clone(),
        stop.clone(),
        clock.clone(),
        RequestTime::default(),
    );
    Jobs::new(JobsParts {
        stop,
        window,
        allocator: Allocator::off(),
        clock,
        scope: gate.scope().clone(),
        gate,
        instance: "solve-generation-test".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    })
}

fn challenge() -> Blocked {
    Blocked::Challenge {
        vendor: "cloudflare".to_owned(),
        signature: "cf-mitigated".to_owned(),
    }
}

/// Three blocked answers: `host-limit` 3 stops `host` by its count.
fn count_stop(job: &JobRef, host: &str) {
    for _ in 0..3 {
        job.record_block(host, Some(&challenge()));
    }
    assert!(job.host_stopped(host), "the count stopped {host}");
}

/// Whether `job` admits one request to `host`; panics on any other refusal.
async fn admitted(cx: &asupersync::Cx, job: &JobRef, host: &str) -> bool {
    match job
        .admit(cx, "bn-14ag", &RequestTarget::new("https", host, 443))
        .await
    {
        Ok(admission) => {
            drop(admission);
            true
        }
        Err(AdmitError::Skipped(skipped)) if skipped.reason == HOST_BLOCKED => false,
        Err(other) => panic!("unexpected refusal: {other:?}"),
    }
}

#[test]
fn only_the_jobs_own_open_generation_for_the_host_passes_a_count_stop() {
    Lab::new("bn-14ag solve generation").run(0, move |cx| async move {
        let jobs = jobs();
        let spec = || JobSpec::new("scan", json!({})).solve();
        let a = jobs.start(&cx, spec()).await.expect("job A");
        let b = jobs.start(&cx, spec()).await.expect("job B");
        let (job_a, job_b) = (a.job_ref(), b.job_ref());
        let a_solve = job_a.start_clearance_solve(HOST).expect("A's generation");
        let b_solve = job_b.start_clearance_solve(HOST).expect("B's generation");
        count_stop(&job_a, HOST);
        count_stop(&job_a, OTHER);

        assert!(
            !admitted(&cx, &job_a, HOST).await,
            "a plain request is stopped"
        );
        let own = job_a.in_clearance_solve(a_solve.generation());
        assert!(
            admitted(&cx, &own, HOST).await,
            "A's own open generation passes"
        );
        assert!(
            admitted(
                &cx,
                &own.nested_for_host(&super::HostKey::new("https", HOST, 443)),
                HOST
            )
            .await,
            "and keeps its identity on the solve listener's nested reference"
        );
        assert!(
            !admitted(&cx, &own, OTHER).await,
            "only the count stop of the host the solve is for"
        );
        let foreign = job_a.in_clearance_solve(b_solve.generation());
        assert!(
            !admitted(&cx, &foreign, HOST).await,
            "another job's generation is no exemption"
        );

        // A generation that found no browser frees the host; the next one
        // has a new number, and the old identity passes nothing.
        let stale = a_solve.generation();
        a_solve.unavailable();
        assert!(
            !admitted(&cx, &own, HOST).await,
            "a released generation is closed"
        );
        let reopened = job_a.start_clearance_solve(HOST).expect("a new generation");
        assert_ne!(stale, reopened.generation());
        assert!(!admitted(&cx, &job_a.in_clearance_solve(stale), HOST).await);
        let current = job_a.in_clearance_solve(reopened.generation());
        assert!(admitted(&cx, &current, HOST).await);

        // A terminal stop is never passed.
        job_a.stop_after_clearance_retry(HOST, &challenge());
        assert!(
            !admitted(&cx, &current, HOST).await,
            "the terminal stop holds"
        );
        reopened.complete();
        b_solve.complete();
        drop((own, foreign, current, job_a, job_b));
        let _ = a.finish(json!({}));
        let _ = b.finish(json!({}));
        jobs.shutdown("bn-14ag unit test complete");
    });
}

#[test]
fn a_completed_generation_passes_no_count_stop() {
    Lab::new("bn-14ag closed generation").run(0, move |cx| async move {
        let jobs = jobs();
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("job");
        let job = handle.job_ref();
        let permit = job.start_clearance_solve(HOST).expect("generation");
        let solving = job.in_clearance_solve(permit.generation());
        count_stop(&job, HOST);
        assert!(admitted(&cx, &solving, HOST).await, "open: passes");
        permit.complete();
        assert!(!admitted(&cx, &solving, HOST).await, "closed: stopped");
        drop((solving, job));
        let _ = handle.finish(json!({}));
        jobs.shutdown("bn-14ag unit test complete");
    });
}
