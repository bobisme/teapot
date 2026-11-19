//! Connection facts.
//!
//! Client and server addresses, TLS version, cipher, SNI, ALPN, the upstream
//! certificate chain and the verification result (recorded even when `--insecure`
//! let a failure through).
//!
//! Owner: bn-2at. Written by bn-3cn (client TLS facts) and bn-3as (upstream chain).
