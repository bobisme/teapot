//! Client-side interception.
//!
//! Per-connection clone of the base `ServerConfig` with a resolver that knows the
//! CONNECT host, ALPN `http/1.1`, client TLS facts recorded on the flow.
//!
//! Owner: bn-3cn.
