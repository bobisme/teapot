//! Message reader.
//!
//! Joins head and body reading, reads pipelined messages in
//! order within the bounded read-ahead, and hands back bytes read past the end of
//! a message (next request, tunnel or TLS bytes) to the caller.
//!
//! Owner: bn-3gj.
