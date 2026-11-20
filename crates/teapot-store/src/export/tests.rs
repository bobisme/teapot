//! Export tests: golden files for every format over a fixed set of flows, a
//! HAR 1.2 structure check, shell round trips for the quoting, real `curl`
//! against a loopback listener, redaction with planted secrets in every
//! format, and the 0600 file mode.

mod fixtures;
mod golden;
mod har_spec;
mod redaction;
mod sh;
mod store;
