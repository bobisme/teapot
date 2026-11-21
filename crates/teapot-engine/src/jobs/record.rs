//! A job's row.
//!
//! Through the store writer: start, counters as it runs, end
//! state and result; at engine start-up (under the engine lock) rows left
//! `running` become `interrupted` and the job counter is raised above the
//! largest stored id.
//!
//! Owner: bn-1woy (M4, notes/m4-layout.md).
