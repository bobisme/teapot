//! The `[checks]` config section (plan 8, 3.3).
//!
//! ```toml
//! [checks]
//! passive-instructions = 1000000   # Lua instructions per passive call
//! passive-body = 1048576           # bytes of decoded body a passive check sees
//! passive-origins = false          # also check scan, fuzz, race and minimise flows
//! ```
//!
//! Defaults from notes/m5-plan-fixes.md questions 2 and 5. A disabled
//! check is a `scripts` matter (`Health::disabled`, bn-gmw9), not a key.
//!
//! Owner: bn-hga0 (M5, notes/m5-layout.md). Registered in
//! `super::SECTIONS` under its slot.
