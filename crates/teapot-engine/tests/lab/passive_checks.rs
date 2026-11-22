//! Lab tests of the passive runner (`teapot_engine::checks::passive`).
//!
//! No
//! byte at any peer from a passive `t.http.send`, out-of-scope and scan
//! flows get no call, an instruction limit does not stop the next flow, the
//! watermark survives a kill. Owner: bn-hga0 (M5, notes/m5-layout.md).
