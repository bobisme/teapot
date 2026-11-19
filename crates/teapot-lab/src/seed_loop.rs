//! Seed loop: run a scenario across many seeds, twice per seed, and check that
//! the seed decides everything and does something.
//!
//! For each seed the two runs must give equal traces (the caller's own type, for
//! example an HTTP trace with ciphertext byte counts) and equal schedules
//! (`trace_fingerprint` and `steps_total`). Across seeds, at least
//! [`SeedLoop::min_distinct_schedules`] different schedules must appear, which
//! catches a seed that changes nothing (for example a seed overridden from the
//! environment, see [`crate::driver`], or a scenario with no concurrency).
//!
//! ```ignore
//! let lab = Lab::new("four clients").workers(4);
//! SeedLoop::new(0..100).check(|seed| lab.run(seed, |cx| scenario(cx)));
//! ```

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::ops::Range;
use std::time::{Duration, Instant};

use crate::driver::{Run, Schedule};

/// A seed range and how many distinct schedules it must produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedLoop {
    seeds: Range<u64>,
    min_distinct_schedules: usize,
}

impl SeedLoop {
    /// Loop over `seeds`. By default at least two distinct schedules must
    /// appear (one when the range holds a single seed).
    #[must_use]
    pub const fn new(seeds: Range<u64>) -> Self {
        let min_distinct_schedules = if seeds.end.saturating_sub(seeds.start) >= 2 {
            2
        } else {
            1
        };
        Self {
            seeds,
            min_distinct_schedules,
        }
    }

    /// Require at least `n` distinct schedules across the seeds.
    #[must_use]
    pub const fn min_distinct_schedules(mut self, n: usize) -> Self {
        self.min_distinct_schedules = n;
        self
    }

    /// Run `run` twice per seed and check the loop; panic with the
    /// [`SeedLoopError`] message on failure.
    ///
    /// `run` must run the scenario with the seed it is given, normally
    /// `|seed| lab.run(seed, …)`; a failed run panics there, naming the scenario
    /// and the seed.
    ///
    /// # Panics
    ///
    /// On every [`SeedLoopError`].
    #[track_caller]
    pub fn check<Tr, F>(&self, run: F) -> SeedLoopSummary
    where
        Tr: Eq + Debug,
        F: FnMut(u64) -> Run<Tr>,
    {
        match self.try_check(run) {
            Ok(summary) => summary,
            Err(error) => panic!("{error}"),
        }
    }

    /// Run `run` twice per seed and check the loop. Stops at the first seed
    /// whose two runs differ.
    ///
    /// # Errors
    ///
    /// See [`SeedLoopError`].
    pub fn try_check<Tr, F>(&self, mut run: F) -> Result<SeedLoopSummary, SeedLoopError<Tr>>
    where
        Tr: Eq + Debug,
        F: FnMut(u64) -> Run<Tr>,
    {
        let started = Instant::now();
        let mut schedules = BTreeSet::new();
        let mut traces: Vec<Tr> = Vec::new();
        for seed in self.seeds.clone() {
            let first = run(seed);
            let second = run(seed);
            for got in [&first, &second] {
                if got.report.seed != seed {
                    return Err(SeedLoopError::WrongSeed {
                        seed,
                        effective: got.report.seed,
                    });
                }
            }
            if first.output != second.output {
                return Err(SeedLoopError::TraceDiverged {
                    seed,
                    first: first.output,
                    second: second.output,
                });
            }
            if first.schedule() != second.schedule() {
                return Err(SeedLoopError::ScheduleDiverged {
                    seed,
                    first: first.schedule(),
                    second: second.schedule(),
                });
            }
            schedules.insert(first.schedule());
            if !traces.contains(&first.output) {
                traces.push(first.output);
            }
        }
        if schedules.len() < self.min_distinct_schedules {
            return Err(SeedLoopError::SeedIgnored {
                seeds: self.seeds.clone(),
                distinct: schedules.len(),
                required: self.min_distinct_schedules,
            });
        }
        Ok(SeedLoopSummary {
            seeds: self.seeds.end.saturating_sub(self.seeds.start),
            distinct_traces: traces.len(),
            distinct_schedules: schedules.len(),
            wall: started.elapsed(),
        })
    }
}

/// What a passing seed loop saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedLoopSummary {
    /// Number of seeds (each was run twice).
    pub seeds: u64,
    /// Distinct traces across seeds.
    pub distinct_traces: usize,
    /// Distinct schedules (`trace_fingerprint`, `steps_total`) across seeds.
    pub distinct_schedules: usize,
    /// Wall time for all runs.
    pub wall: Duration,
}

/// A failed seed loop.
#[derive(Debug, thiserror::Error)]
pub enum SeedLoopError<Tr> {
    /// Two runs with the same seed gave different traces.
    #[error(
        "seed {seed}: two runs with the same seed gave different traces\nfirst run:  {first:?}\nsecond run: {second:?}"
    )]
    TraceDiverged {
        /// The first diverging seed.
        seed: u64,
        /// Trace of the first run.
        first: Tr,
        /// Trace of the second run.
        second: Tr,
    },
    /// Two runs with the same seed gave equal traces but different schedules.
    #[error(
        "seed {seed}: two runs with the same seed took different schedules\nfirst run:  {first:?}\nsecond run: {second:?}"
    )]
    ScheduleDiverged {
        /// The first diverging seed.
        seed: u64,
        /// Schedule of the first run.
        first: Schedule,
        /// Schedule of the second run.
        second: Schedule,
    },
    /// A run reported another seed than the one it was given.
    #[error(
        "seed {seed}: the run reports seed {effective}; the closure must run the seed it is given"
    )]
    WrongSeed {
        /// The seed given to the closure.
        seed: u64,
        /// The seed in the run's report.
        effective: u64,
    },
    /// Too few distinct schedules: the seed does not change the interleaving.
    #[error(
        "seeds {seeds:?} gave {distinct} distinct schedule(s), {required} required: the seed is not \
         changing the interleaving (overridden, or a scenario with nothing to interleave)"
    )]
    SeedIgnored {
        /// The seed range.
        seeds: Range<u64>,
        /// Distinct schedules seen.
        distinct: usize,
        /// Distinct schedules required.
        required: usize,
    },
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use crate::driver::{Lab, SEED_VAR, testing};

    use super::*;

    #[test]
    fn hundred_seeds_twice_each_are_equal_differ_across_seeds_and_are_fast() {
        let lab = Lab::new("echo, 4 clients").workers(4);
        let summary = SeedLoop::new(0..100)
            .min_distinct_schedules(10)
            .check(|seed| lab.run(seed, |cx| testing::echo(cx, 4)));
        eprintln!("{summary:?}");
        assert_eq!(summary.seeds, 100);
        // The completion order is the seed's choice: many different traces.
        assert!(summary.distinct_traces >= 10, "{summary:?}");
        assert!(summary.wall < Duration::from_secs(1), "{summary:?}");
    }

    /// Fails when `ASUPERSYNC_LAB_TEST_SEED` is set (see the test below, which
    /// runs it in a child process with the variable set).
    #[test]
    fn seed_loop_for_the_env_guard() {
        let lab = Lab::new("echo, 2 clients").workers(2);
        SeedLoop::new(0..20).check(|seed| lab.run(seed, |cx| testing::echo(cx, 2)));
    }

    #[test]
    fn with_the_seed_variable_set_a_seed_loop_fails_and_names_it() {
        let exe = std::env::current_exe().expect("test binary path");
        for value in ["5", "0"] {
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "seed_loop::tests::seed_loop_for_the_env_guard",
                    "--test-threads=1",
                ])
                .env(SEED_VAR, value)
                .output()
                .expect("run the test binary");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(text.contains("1 failed"), "{SEED_VAR}={value}: {text}");
            assert!(
                text.contains(&format!("{SEED_VAR}=\"{value}\" is set")),
                "{SEED_VAR}={value}: {text}"
            );
            assert!(!out.status.success());
        }
    }

    fn fake_run<Tr>(seed: u64, output: Tr, fingerprint: u64) -> Run<Tr> {
        // A real report, then the fields the loop compares are set by hand.
        let mut report = Lab::new("fake").run(seed, |_cx| async {}).report;
        report.trace_fingerprint = fingerprint;
        report.steps_total = 1;
        Run { output, report }
    }

    #[test]
    fn the_first_diverging_seed_is_reported_with_both_traces() {
        let calls = AtomicU64::new(0);
        let error = SeedLoop::new(0..10)
            .try_check(|seed| {
                let n = calls.fetch_add(1, Ordering::Relaxed);
                // Seed 3's second run differs.
                let trace = if seed == 3 && n % 2 == 1 {
                    vec!["b", "a"]
                } else {
                    vec!["a", "b"]
                };
                fake_run(seed, trace, seed)
            })
            .expect_err("must diverge");
        let message = error.to_string();
        assert!(
            matches!(error, SeedLoopError::TraceDiverged { seed: 3, .. }),
            "{message}"
        );
        assert!(message.contains(r#"["a", "b"]"#), "{message}");
        assert!(message.contains(r#"["b", "a"]"#), "{message}");
    }

    #[test]
    fn a_schedule_divergence_is_reported() {
        let calls = AtomicU64::new(0);
        let error = SeedLoop::new(0..4)
            .try_check(|seed| {
                let n = calls.fetch_add(1, Ordering::Relaxed);
                fake_run(seed, (), seed * 10 + n % 2)
            })
            .expect_err("must diverge");
        assert!(
            matches!(error, SeedLoopError::ScheduleDiverged { seed: 0, .. }),
            "{error}"
        );
    }

    #[test]
    fn a_seed_that_changes_nothing_fails_the_loop() {
        let error = SeedLoop::new(0..10)
            .try_check(|seed| fake_run(seed, (), 42))
            .expect_err("one schedule for ten seeds");
        assert!(
            matches!(
                error,
                SeedLoopError::SeedIgnored {
                    distinct: 1,
                    required: 2,
                    ..
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn a_closure_that_ignores_its_seed_fails_the_loop() {
        let error = SeedLoop::new(0..3)
            .try_check(|_seed| fake_run(7, (), 1))
            .expect_err("wrong seed");
        assert!(
            matches!(
                error,
                SeedLoopError::WrongSeed {
                    seed: 0,
                    effective: 7
                }
            ),
            "{error}"
        );
    }
}
