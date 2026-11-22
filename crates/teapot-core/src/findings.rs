//! The finding model (plan 9.15), sans-io.
//!
//! A finding: check id, severity (`info`, `low`, `medium`, `high`,
//! `critical`), confidence (`tentative`, `firm`, `certain`), endpoint
//! (shape key, scheme, host, port, method, template), point
//! (`crate::points::PointId` and the point), title, description,
//! remediation, detail, evidence flow ids with roles (`evidence`,
//! `baseline`, `control`, `reference`).
//!
//! `fingerprint(check_id, shape_key, point_id) -> Fingerprint`: a BLAKE3
//! of the three, prefixed with its version (`FINGERPRINT_VERSION`, 1 in
//! M5); never a flow id or a time. The store merges by it
//! (`findings.fingerprint`, `sql/v8_m5.sql`); SARIF export uses it as
//! `partialFingerprints`. A host-wide finding uses the host's root shape
//! and no point.
//!
//! Owner: bn-2xvu (M5, notes/m5-layout.md).
