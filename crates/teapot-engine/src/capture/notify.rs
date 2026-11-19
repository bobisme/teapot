//! Client notifications: at most one outstanding "changed" notice, acknowledged
//! before the client reads the store; a slow client is told of a gap.
//!
//! Owner: bn-32s.
