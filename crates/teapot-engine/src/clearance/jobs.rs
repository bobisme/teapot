//! Job-listener acquisition boundary.
//!
//! The solver owned by bn-33km supplies only credentials and its admitted
//! destination. It cannot assert an egress value: acquisition and resumed job
//! traffic use the same runtime provider as manual capture and replay.

use teapot_core::flow::Destination;

use super::{CapturedClearance, Clearances, RecordError, Recorded};

/// Record credentials observed on a clearance-solving job listener.
///
/// # Errors
///
/// [`RecordError`] when the HTTPS destination, current provider or store is
/// unusable.
pub fn record(
    clearances: &Clearances,
    destination: &Destination,
    captured: CapturedClearance,
) -> Result<Recorded, RecordError> {
    clearances.record(destination, captured)
}
