//! A stream wrapper that replays bytes read ahead (the codec's leftover buffer)
//! before reading the socket.
//!
//! Needed before the TLS handshake after CONNECT, and before a tunnel or
//! WebSocket relay starts.
//!
//! Owner: bn-3cn. Read by bn-1v0 and bn-qap.
