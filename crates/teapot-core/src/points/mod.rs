//! Insertion points (plan 9.2): every place in a request a payload can go,
//! sans-io.
//!
//! `points(request, body, options) -> Vec<Point>` (bn-2ovj). A `Point`
//! has a location (query, form, json, xml, multipart, cookie, header, path
//! segment, nested), a name, the concrete address the edit language writes
//! (`$.a[0].b`, a segment index), the original value, a class (`query`,
//! `body`, `path`, `cookie`, `header`, `ambient`) and a stable `PointId`
//! built from the location and address, never the value. At most 512
//! points per request; headers only from `[scan] headers` (the options
//! carry the list, the engine reads the config).
//!
//! Contract two bones share: `PointId`'s text form is the `point_id`
//! column of `findings`, `leads` and `endpoint_tests` (`sql/v8_m5.sql`) and
//! an input of `crate::findings` fingerprints, so it never changes once
//! M5 ships; `Point` serialises to the `point` JSON column.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | `Point`, `PointClass`, `PointId`, `points()` | bn-2ovj |
//! | `nested.rs` | values that decode into inner points, with the chain | bn-1cea |
//! | `write.rs` | `Point::with(payload) -> EditedRequest` | bn-3ig5 |
//! | `spec.rs` | `--at` specs and `§markers§` raw templates | bn-3ig5 |
//!
//! Owner: bn-2ovj. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod nested;
pub mod spec;
pub mod write;
