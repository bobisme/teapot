//! rustls `ResolvesServerCert` that mints or fetches a leaf; the name is the SNI,
//! else the CONNECT authority.
//!
//! Owner: bn-2t4. bn-3cn builds one per connection with the CONNECT host.
