//! The stop path (plan 4, 5.4, 9.5): an engine-wide stop of originated traffic,
//! never queued behind data.
//!
//! A generation counter plus a cancel of the region that holds originated work;
//! every originated write checks the generation it was admitted under. Operator
//! stops are one-shot; pass stops latch until the pass is valid again and
//! `teapot resume` is run. Builds on the gate's latched stop (`gate::watch`,
//! M1).
//!
//! Owner: bn-1ih. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
