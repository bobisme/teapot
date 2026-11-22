//! The passive check runner (plan 3.2, 3.3, 6.5, 8).
//!
//! A follower behind the
//! writer, like the site-map follower (`crate::discovery`). It takes
//! committed flows in id order from `passive_state.watermark`
//! (`sql/v8_m5.sql`, survives restart), skips out-of-scope flows and, unless
//! `[checks] passive-origins`, flows of origin scan, fuzz, race and
//! minimise, and submits each to the check state where every enabled
//! passive check and lead rule runs on a read-only snapshot with at most
//! `[checks] passive-body` bytes of decoded body and
//! `[checks] passive-instructions` per call. `t.http.send` and mutating
//! `t.cmd` raise `not-in-passive` (bn-kmq3's error shape). A bounded queue:
//! when full the follower waits; capture never waits. `proxy status` shows
//! the backlog (`Pending::passive_backlog`). `scan start --passive
//! <filter>` replays history through it as a job. Never sends.
//!
//! Owner: bn-hga0 (M5, notes/m5-layout.md).
