//! Dedicated request units of a referenced send (bn-6e58).
//!
//! A send with a caller's reference (`requests send --ref REF`) takes no
//! unit from the shared block. Each request it writes is its own hallpass debit of one unit, made at the
//! moment the block allocator would have handed a unit
//! ([`super::Allocator::dedicated`]), under a caller reference derived from
//! REF ([`derived_reference`]) with `require_new_ref`, so the ledger can say
//! what that send was charged and nothing else is attributed to it.
//!
//! # Where a send's units come from
//!
//! [`UnitSource`] on `crate::replay::Send`: [`UnitSource::Shared`] for every
//! send (the block allocator, as before), [`UnitSource::Dedicated`] for a
//! referenced `requests send`, and [`UnitSource::Reserved`] for the actual
//! sends of a compound command that owns one up-front reservation. A clone
//! of the send (the one retry after a login), and a CSRF source fetch, share
//! the same source. With
//! dedicated units its debits continue the send's ordinal; with reserved
//! units it consumes the next unit already held by the command. Login macro
//! steps are sends of their own: without a caller run they retain shared
//! accounting; for `requests send --run`, the turn winner is a separate
//! referenced job member of that run.
//!
//! # The derived reference
//!
//! hallpass takes a caller reference of at most [`MAX_CALLER_REF`]
//! characters with no control or bidirectional marks; REF is 1 to 128 bytes
//! of `[A-Za-z0-9._:-]`. The derived form is
//!
//! ```text
//! teapot/<project-id>/<REF>        the first request of the send (n = 0)
//! teapot/<project-id>/<REF>/<n>    the n-th request after it (1..=999)
//! ```
//!
//! with `<REF>` replaced by `#` and the SHA-256 of REF in hex when REF is
//! longer than [`READABLE_MAX`] bytes, so the form always fits. The project
//! id (the store's random 32 hex digits) keeps two projects on one pass apart
//! (a REF is unique per project only). REF holds no `/` and cannot start with
//! `#`, so every form parses back to one (project, REF, n).
//!
//! Owner: bn-6e58.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use hallpass::{Digest, MAX_CALLER_REF};

use super::{AllocError, Units};
use crate::stop::JobId;
/// The first segment of every reference teapot derives.
pub const PREFIX: &str = "teapot/";
/// The highest ordinal of a request in one send (a send makes at most 42:
/// the first, 20 redirect hops, a retry and its hops).
pub const MAX_ORDINAL: u32 = 999;
/// Hex digits of a project id.
const PROJECT_ID_LEN: usize = 32;
/// The longest REF written as it is: the rest of the form takes
/// `teapot/` + 32 + `/` and at most `/999`.
pub const READABLE_MAX: usize = MAX_CALLER_REF - PREFIX.len() - PROJECT_ID_LEN - 1 - 4;
/// The note on every dedicated debit. Fixed text: never a label or anything
/// captured.
pub const NOTE: &str = "teapot: one request unit of a referenced send";
/// The note on every referenced job debit.
pub const JOB_NOTE: &str = "teapot: one request unit of a referenced job";

/// One debit made for a dedicated unit. Its owner converts it to the
/// persistent row type it owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedicatedCharge {
    /// The ordinal in this reference.
    pub n: u64,
    /// The derived hallpass caller reference.
    pub reference: String,
    /// The ledger sequence.
    pub seq: u64,
    /// The pass digest Hallpass decided under.
    pub digest: String,
    /// Request units charged (always one).
    pub amount: u64,
    /// The target Hallpass recorded, when any.
    pub target: Option<String>,
}

/// The hallpass caller reference of request `n` of the send with reference
/// `reference` in project `project` (module docs).
#[must_use]
pub fn derived_reference(project: &str, reference: &str, n: u32) -> String {
    let key = if reference.len() > READABLE_MAX {
        let hex = Digest::of(reference.as_bytes()).to_string();
        format!("#{}", hex.trim_start_matches("sha256:"))
    } else {
        reference.to_owned()
    };
    if n == 0 {
        format!("{PREFIX}{project}/{key}")
    } else {
        format!("{PREFIX}{project}/{key}/{n}")
    }
}

/// The hallpass caller reference of request `n` of a referenced job.
///
/// The `job` segment prevents a job and a one-off send with the same caller
/// reference from colliding; the ordinal is always present. Its durable
/// range ends at [`teapot_store::jobs::MAX_CHARGE_ORDINAL`], because the
/// exclusive high-water is a signed SQLite INTEGER.
#[must_use]
pub fn derived_job_reference(project: &str, reference: &str, n: u64) -> String {
    format!("{}{n}", job_reference_prefix(project, reference))
}

pub(crate) fn job_reference_prefix(project: &str, reference: &str) -> String {
    const JOB_PREFIX: &str = "job/";
    const ORDINAL_SUFFIX: usize = 1 + 20; // `/` plus every decimal u64.
    let readable =
        MAX_CALLER_REF - PREFIX.len() - PROJECT_ID_LEN - 1 - JOB_PREFIX.len() - ORDINAL_SUFFIX;
    let key = if reference.len() > readable {
        let hex = Digest::of(reference.as_bytes()).to_string();
        let hex = hex.trim_start_matches("sha256:");
        let kept = readable.saturating_sub(1);
        format!("#{}", &hex[..kept.min(hex.len())])
    } else {
        reference.to_owned()
    };
    format!("{PREFIX}{project}/{JOB_PREFIX}{key}/")
}

/// Where a recorded debit goes before its request may be dialled: the
/// referenced send's write-ahead record (`send_refs.charges`).
pub trait ChargeLog: Send + Sync {
    /// Durably records that ordinal `n` is about to be debited. Job logs use
    /// this as a receipt-lookup high-water mark; one-off sends are serial
    /// and need no extra write.
    fn attempting<'a>(
        &'a self,
        _cx: &'a asupersync::Cx,
        _n: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(std::future::ready(Ok(())))
    }

    /// Records `charge` durably.
    ///
    /// # Errors
    ///
    /// Why it was not recorded, in words: the request is then not sent.
    fn charged<'a>(
        &'a self,
        cx: &'a asupersync::Cx,
        charge: DedicatedCharge,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;
}

struct Inner {
    project: String,
    reference: String,
    /// Ordinals reserved for debit attempts. An ordinal is never reused:
    /// cancellation can drop the waiter after Hallpass recorded its debit.
    ordinals: Mutex<Ordinals>,
    kind: Kind,
    job: Option<JobId>,
    log: Box<dyn ChargeLog>,
}

#[derive(Debug, Default)]
struct Ordinals {
    next: u64,
    exhausted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Send,
    Job,
}

/// The dedicated units of one referenced send (module docs). Clones share
/// the ordinal and the log; equal only to its clones.
#[derive(Clone)]
pub struct Dedicated(Arc<Inner>);

impl Dedicated {
    /// The units of the send with `reference` in project `project`, each
    /// debit written to `log`.
    #[must_use]
    pub fn new(project: &str, reference: &str, log: Box<dyn ChargeLog>) -> Self {
        Self(Arc::new(Inner {
            project: project.to_owned(),
            reference: reference.to_owned(),
            ordinals: Mutex::new(Ordinals::default()),
            kind: Kind::Send,
            job: None,
            log,
        }))
    }

    /// The units of the job with `reference` in `project`.
    #[must_use]
    pub fn for_job(project: &str, reference: &str, job: JobId, log: Box<dyn ChargeLog>) -> Self {
        Self(Arc::new(Inner {
            project: project.to_owned(),
            reference: reference.to_owned(),
            ordinals: Mutex::new(Ordinals::default()),
            kind: Kind::Job,
            job: Some(job),
            log,
        }))
    }

    /// The caller's reference.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.0.reference
    }

    /// Reserves the next debit ordinal. It is consumed even when the caller
    /// is cancelled or Hallpass refuses: only the ledger can establish
    /// whether an asynchronous spend completed, so reuse would risk a
    /// duplicate debit reference. Gaps are safe: jobs persist the attempted
    /// high-water before spending, while serial one-off sends probe one past
    /// their last recorded charge.
    pub(crate) fn take(&self) -> Option<u64> {
        self.take_many(1)?.pop()
    }

    /// Reserves `count` consecutive debit ordinals as one indivisible range.
    ///
    /// Compound jobs persist the exclusive end of this range before asking
    /// Hallpass to commit the matching atomic reference batch. No concurrent
    /// scalar debit can interleave an ordinal, and failure reserves no
    /// partial range.
    pub(crate) fn take_many(&self, count: usize) -> Option<Vec<u64>> {
        if count == 0 {
            return Some(Vec::new());
        }
        let mut ordinals = self
            .0
            .ordinals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if ordinals.exhausted {
            return None;
        }
        let last = match self.0.kind {
            Kind::Send => u64::from(MAX_ORDINAL),
            Kind::Job => teapot_store::jobs::MAX_CHARGE_ORDINAL,
        };
        let first = ordinals.next;
        let count = u64::try_from(count).ok()?;
        let end = first.checked_add(count.checked_sub(1)?)?;
        if end > last {
            ordinals.exhausted = true;
            return None;
        }
        if end == last {
            ordinals.exhausted = true;
        } else {
            ordinals.next = end + 1;
        }
        drop(ordinals);
        Some((first..=end).collect())
    }

    /// The hallpass reference of debit `n`.
    pub(crate) fn derived(&self, n: u64) -> Option<String> {
        match self.0.kind {
            Kind::Send => u32::try_from(n)
                .ok()
                .filter(|n| *n <= MAX_ORDINAL)
                .map(|n| derived_reference(&self.0.project, &self.0.reference, n)),
            Kind::Job => Some(derived_job_reference(&self.0.project, &self.0.reference, n)),
        }
    }

    /// The fixed, non-captured note Hallpass records.
    pub(crate) fn note(&self) -> &'static str {
        match self.0.kind {
            Kind::Send => NOTE,
            Kind::Job => JOB_NOTE,
        }
    }

    pub(crate) fn job(&self) -> Option<JobId> {
        self.0.job
    }

    pub(crate) async fn log(
        &self,
        cx: &asupersync::Cx,
        charge: DedicatedCharge,
    ) -> Result<(), String> {
        self.0.log.charged(cx, charge).await
    }

    pub(crate) async fn attempting(&self, cx: &asupersync::Cx, n: u64) -> Result<(), String> {
        self.0.log.attempting(cx, n).await
    }
}

impl fmt::Debug for Dedicated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Dedicated").field(&self.0.reference).finish()
    }
}

impl PartialEq for Dedicated {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Dedicated {}

/// One all-or-none reservation shared by the sends of a compound command.
///
/// A clone is an ownership token, not another reservation. Each actual
/// request takes its unit from the same held [`Units`], and the final clone
/// returns whatever was not used to the allocator. This lets a macro's prep
/// sends and its final race keep the command's initial reservation across
/// awaits without making those sends special to the replay client. A slice
/// taken for a send and dropped before its write returns its unused unit in
/// the same way, so cancellation and pre-write refusal do not consume it.
#[derive(Clone)]
pub struct ReservedUnits(Arc<Mutex<Units>>, bool);

impl ReservedUnits {
    /// Own `units` until all clones have gone away.
    #[must_use]
    pub fn new(units: Units) -> Self {
        Self(Arc::new(Mutex::new(units)), false)
    }

    /// The same reservation, but a send that finds it empty draws from the
    /// shared allocator as an ordinary send does (`flows replay --follow`:
    /// the redirect hops of a send whose first units were reserved with its
    /// CSRF source request).
    #[must_use]
    pub const fn then_shared(mut self) -> Self {
        self.1 = true;
        self
    }

    /// True when an empty reservation falls back to the shared allocator.
    #[must_use]
    pub const fn falls_back_to_shared(&self) -> bool {
        self.1
    }

    /// Takes exactly `n` units from the reservation, or none when it cannot.
    ///
    /// # Errors
    ///
    /// [`AllocError::Exhausted`] when fewer than `n` remain.
    pub fn take(&self, n: u64) -> Result<Units, AllocError> {
        let mut units = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if units.left() < n {
            return Err(AllocError::Exhausted);
        }
        Ok(units.split(n))
    }

    /// Units still held for this compound command.
    #[must_use]
    pub fn left(&self) -> u64 {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).left()
    }
}

impl fmt::Debug for ReservedUnits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservedUnits")
            .field("left", &self.left())
            .finish_non_exhaustive()
    }
}

impl PartialEq for ReservedUnits {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ReservedUnits {}

/// Where a send's request units come from (module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UnitSource {
    /// The shared block allocator.
    #[default]
    Shared,
    /// Each unit its own hallpass debit under a derived reference.
    Dedicated(Dedicated),
    /// Units held by a compound command and shared by its actual sends.
    Reserved(ReservedUnits),
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROJECT: &str = "0123456789abcdef0123456789abcdef";

    fn unmetered(n: u64) -> Units {
        Units {
            left: n,
            meter: None,
            dedicated: false,
        }
    }

    #[test]
    fn reserved_units_are_one_owned_pool_and_take_all_or_none() {
        let reserved = ReservedUnits::new(unmetered(20));
        let prep = reserved.clone();
        let mut first = prep.take(1).expect("one prep unit");
        first.use_one().expect("prep send uses it");
        assert_eq!(reserved.left(), 19);

        let refused = reserved.take(20).expect_err("cannot partially take");
        assert_eq!(refused, AllocError::Exhausted);
        assert_eq!(reserved.left(), 19, "a refused take consumes nothing");

        let final_race = reserved.take(19).expect("the held final slice");
        assert_eq!(final_race.left(), 19);
        assert_eq!(prep.left(), 0, "every clone sees the same ownership");
    }

    #[test]
    fn every_derived_reference_fits_hallpass_and_parses_back_to_one_send() {
        assert_eq!(
            derived_reference(PROJECT, "order-7", 0),
            format!("teapot/{PROJECT}/order-7")
        );
        assert_eq!(
            derived_reference(PROJECT, "order-7", 3),
            format!("teapot/{PROJECT}/order-7/3")
        );
        let longest_readable = "a".repeat(READABLE_MAX);
        let hashed = "a".repeat(READABLE_MAX + 1);
        let longest = "z".repeat(128);
        let mut seen = std::collections::HashSet::new();
        for reference in [
            "a",
            "order-7",
            "order-7.1",
            "a:b",
            longest_readable.as_str(),
            hashed.as_str(),
            longest.as_str(),
        ] {
            for n in [0, 1, 2, 10, MAX_ORDINAL] {
                let derived = derived_reference(PROJECT, reference, n);
                assert!(derived.chars().count() <= MAX_CALLER_REF, "{derived}");
                assert!(!derived.chars().any(char::is_control), "{derived}");
                assert!(seen.insert(derived.clone()), "collision: {derived}");
            }
        }
        assert!(derived_reference(PROJECT, &hashed, 0).contains("/#"));
        assert!(!derived_reference(PROJECT, &longest_readable, 0).contains('#'));
        // Another project, the same REF: another reference.
        assert_ne!(
            derived_reference(PROJECT, "order-7", 0),
            derived_reference(&"f".repeat(32), "order-7", 0)
        );
    }

    #[test]
    fn job_references_are_separate_and_fit_the_durable_ordinal_space() {
        let longest = "z".repeat(128);
        for n in [0, 1, 999, teapot_store::jobs::MAX_CHARGE_ORDINAL] {
            let derived = derived_job_reference(PROJECT, &longest, n);
            assert!(derived.len() <= MAX_CALLER_REF, "{derived}");
            assert!(derived.contains("/job/#"), "{derived}");
            assert!(derived.ends_with(&format!("/{n}")), "{derived}");
        }
        assert_ne!(
            derived_job_reference(PROJECT, "order-7", 0),
            derived_reference(PROJECT, "order-7", 0)
        );
    }
}
