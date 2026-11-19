//! Upstream `rustls::ClientConfig`: native roots plus the recording verifier,
//! passed to `TlsConnector::new` (not `TlsConnectorBuilder`).
//!
//! A non-CA extra trust anchor is used or refused with an error, never dropped.
//!
//! Owner: bn-3as.
