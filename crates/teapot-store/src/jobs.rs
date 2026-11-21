//! Job rows.
//!
//! Plan 6.6, 7.2, 9.5; on the `jobs` table of schema version 6
//! (`sql/v6_m4.sql`): kind, state, the engine instance, times, the session,
//! the scope snapshot and settings it ran under, the pass ID and digest
//! (both NULL: unbound), budgets, counters (sent, refused, blocked, errors,
//! units, own-traffic refused) and the result. Writes go through the writer
//! like every row; reads work offline (`jobs list` with no engine).
//!
//! A job's id is its `JobId` from the engine's one counter
//! (`teapot_engine::lua::next_job_id`, shared with Lua jobs so job-scoped
//! stops never collide; lead, bn-2ci). The engine raises that counter above
//! `max(jobs.id)` at start-up under the engine lock, so ids never repeat
//! across runs. Rows left `running` by a crash are marked `interrupted` then.
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).
