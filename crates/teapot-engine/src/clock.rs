//! The `Clock` trait: `now_utc() -> OffsetDateTime`.
//!
//! Production returns the wall clock; the lab clock (teapot-lab `clock`) returns
//! a base date plus `Cx::now()`. Also the adapter that gives rustls a
//! `TimeProvider` from a `Clock`. No decision path reads the wall clock except
//! the production `Clock`.
//!
//! Owner: bn-2fs. Read by bn-2t4 (validity dates), bn-3e1 (`now` for hallpass),
//! bn-3as and bn-3cn (rustls configs).
