//! Connection dispatch.
//!
//! Peek the first bytes (TLS `ClientHello`, HTTP request) and route; generic over
//! the stream type so the lab can hand in a `VirtualTcpStream`; region handling
//! per plan 5.4.
//!
//! Owner: bn-1kw.
