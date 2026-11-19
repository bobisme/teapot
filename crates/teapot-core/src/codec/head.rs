//! Request and response head parser: a state machine over httparse with its
//! lenient options, keeping the original bytes and recording every anomaly.
//!
//! The parse result carries the bytes read past the head (the leftover buffer)
//! explicitly, so a CONNECT's early `ClientHello` cannot be dropped.
//!
//! Owner: bn-136. Test corpus of well-formed and odd heads: `crates/teapot-core/tests/corpus/`.
