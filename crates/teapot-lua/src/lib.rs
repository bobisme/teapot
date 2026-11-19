//! Embedded Lua states: the Lua host thread, the `teapot` Lua API and the bundled
//! checks. Lua runs on its own threads. It must not use the async runtime
//! (asupersync) or touch the network directly; it reaches the rest of the
//! program only through the command registry in `teapot-api`.
