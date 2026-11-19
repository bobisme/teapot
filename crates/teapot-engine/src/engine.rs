//! The engine value: start-up order (lock, store, CA, listener, registry, control
//! socket) and shutdown.
//!
//! Each bone puts its own start-up step in its own module and adds one call here.
//!
//! Owner: bn-1kw. Wiring calls added by bn-32s, bn-1du, bn-2rt, bn-3p1, bn-wzw.
