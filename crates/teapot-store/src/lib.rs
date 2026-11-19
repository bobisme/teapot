//! SQLite schema, the writer thread, queries, and HAR import and export. It runs
//! on plain threads and owns its own connections. It must not use the async
//! runtime (asupersync), and it must not depend on the engine, the TUI or Lua.
