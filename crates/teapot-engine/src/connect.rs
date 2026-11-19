//! CONNECT handling: reply 200, peek again, TLS to interception, anything else to
//! a raw tunnel.
//!
//! A tunnel opens only from CONNECT or Upgrade, never from a parse error.
//!
//! Owner: bn-3cn.
