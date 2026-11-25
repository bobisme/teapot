//! Manual-browser acquisition boundary.
//!
//! The response observer owned by bn-2m4t supplies only credentials and the
//! admitted destination. This adapter deliberately has no egress argument:
//! manual browser capture uses the same runtime provider as later replay and
//! job-listener application.

use teapot_core::flow::Destination;

use super::{CapturedClearance, Clearances, RecordError, Recorded};

/// Record credentials observed from a browser routed through teapot.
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
