//! The Jobs view (plan 4, 7.2).
//!
//! Jobs with kind, state, budgets used,
//! refused, blocked and progress; detail per kind (crawl; scan: endpoints
//! and findings so far; fuzz: the result grid sortable by column, matched
//! rows highlighted; race: the grouped table); a stop key with confirm. The
//! header's `jobs: N` (bn-31vi, today the result overlay) opens this view
//! instead. View key 7, context `actions::JOBS`.
//!
//! Owner: bn-20dy (M5, notes/m5-layout.md).
