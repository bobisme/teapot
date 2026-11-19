//! The `Clock` trait: one source of "what time is it" for the whole engine.
//!
//! Everything that asks the time reads a [`Clock`]: the pass window checks (hallpass takes
//! `now: OffsetDateTime` from its caller), the certificate minter (not-before and
//! not-after), rustls certificate verification (through [`ClockTimeProvider`]) and
//! log and flow timestamps. [`SystemClock`], in this file, is the only code in the engine
//! that reads the operating system's clock. The lab clock (teapot-lab `clock`) is a fixed
//! base date plus asupersync's virtual time, so a test moves a pass window or a
//! certificate's validity past its end by advancing virtual time.
//!
//! ## Sharing: `Arc<dyn Clock>`
//!
//! The engine passes a clock as a [`SharedClock`] (`Arc<dyn Clock>`), not as a generic
//! parameter. A generic would spread a type parameter through the minter, the gate,
//! the connection task and both rustls configs, and rustls itself needs a trait object
//! (`Arc<dyn TimeProvider>`). A clock is read a few times per connection, so the
//! virtual call costs nothing that matters, and cloning is one atomic increment.
//!
//! Owner: bn-2fs. Read by bn-2t4 (validity dates), bn-3e1 (`now` for hallpass),
//! bn-3as and bn-3cn (rustls configs).

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::time_provider::TimeProvider;
use rustls_pki_types::UnixTime;
use time::OffsetDateTime;

/// A shared clock. Clone it freely.
pub type SharedClock = Arc<dyn Clock>;

/// A source of the current time.
///
/// Implementations must be cheap and must not block. Two readings from one
/// clock never go backwards in [`Clock::monotonic`]; [`Clock::now_utc`] follows
/// the clock's own notion of the date and may be set backwards by a test clock.
pub trait Clock: fmt::Debug + Send + Sync {
    /// The current date and time in UTC. Use this for anything compared with a
    /// calendar date: pass windows, certificate validity, timestamps on records.
    fn now_utc(&self) -> OffsetDateTime;

    /// Time since an origin that is fixed for the life of this clock (its
    /// creation in production, virtual time zero in the lab). Use differences of
    /// two readings for durations: it never goes backwards.
    fn monotonic(&self) -> Duration;
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now_utc(&self) -> OffsetDateTime {
        (**self).now_utc()
    }

    fn monotonic(&self) -> Duration {
        (**self).monotonic()
    }
}

/// The production clock: the operating system's wall clock and monotonic clock.
///
/// This is the one place in the engine that reads them. A test in
/// `tests/lab/clock.rs` scans the engine's sources and fails if any other file
/// does.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// A system clock whose [`Clock::monotonic`] origin is now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// This clock as a [`SharedClock`].
    #[must_use]
    pub fn shared() -> SharedClock {
        Arc::new(Self::new())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_utc(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn monotonic(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Gives rustls the time from a [`Clock`].
///
/// Certificate expiry then follows the engine's clock (virtual in the lab). Set it
/// on both the client and the server config with `ClientConfig::builder_with_details` and
/// `ServerConfig::builder_with_details`.
#[derive(Debug, Clone)]
pub struct ClockTimeProvider {
    clock: SharedClock,
}

impl ClockTimeProvider {
    /// An adapter over `clock`.
    #[must_use]
    pub fn new(clock: SharedClock) -> Self {
        Self { clock }
    }

    /// The adapter as the `Arc<dyn TimeProvider>` rustls takes.
    #[must_use]
    pub fn into_provider(self) -> Arc<dyn TimeProvider> {
        Arc::new(self)
    }
}

impl TimeProvider for ClockTimeProvider {
    /// `None` (rustls then fails the handshake) when the clock reads a date
    /// before 1970, which rustls cannot represent.
    fn current_time(&self) -> Option<UnixTime> {
        let nanos = self.clock.now_utc().unix_timestamp_nanos();
        let nanos = u128::try_from(nanos).ok()?;
        let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
        let sub = u32::try_from(nanos % 1_000_000_000).ok()?;
        Some(UnixTime::since_unix_epoch(Duration::new(secs, sub)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_is_recent_and_monotonic() {
        let clock = SystemClock::new();
        assert!(clock.now_utc().year() >= 2026);
        let a = clock.monotonic();
        let b = clock.monotonic();
        assert!(b >= a);
    }

    #[test]
    fn adapter_reports_the_clock_instant() {
        let clock = SystemClock::shared();
        let provider = ClockTimeProvider::new(clock);
        let got = provider.current_time().map(|t| t.as_secs());
        let want = OffsetDateTime::now_utc().unix_timestamp();
        let got = i64::try_from(got.unwrap_or(0)).unwrap_or(0);
        assert!((got - want).abs() <= 2);
    }
}
