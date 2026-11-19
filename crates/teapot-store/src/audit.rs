//! Audit log: rows in the `events` table for commands that change state, with the
//! pass ID and digest in force; secret arguments as references.
//!
//! Owner: bn-3je (writes the sink for the registry's audit middleware; the table
//! is bn-2my's).
