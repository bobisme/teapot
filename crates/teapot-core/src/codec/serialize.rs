//! Next-hop serializer.
//!
//! Header order and casing kept; absolute-form rewritten to origin-form;
//! `Proxy-Authorization`, `Proxy-Connection` and the hop-by-hop headers named in
//! `Connection` dropped; edited messages re-serialised with `Content-Length`
//! corrected. Records the bytes sent.
//!
//! Owner: bn-2u3.
