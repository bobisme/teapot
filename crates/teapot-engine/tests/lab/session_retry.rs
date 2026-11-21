//! Lab tests of bn-k64x (M4, notes/m4-layout.md): one login and one retry on
//! an expired session; a login that does not log in pauses the session;
//! 20 concurrent senders cause one login; act-then-drop through replay is
//! never retried; a crawl GET with an unknown outcome is retried once;
//! `teapot stop` during the login.
