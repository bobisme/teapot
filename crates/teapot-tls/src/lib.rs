//! The crypto provider of every rustls configuration teapot builds (bn-3mmjy).
//!
//! [`provider`] is the one place that names a provider. Everything else calls
//! it and passes the result to `builder_with_provider` or
//! `builder_with_details`: the upstream client, the interception server, the
//! out-of-band server and its client, the lab, the testbed and the tests. A
//! guard, `provider_guard.rs` in teapot-test-support's tests, fails on any
//! other way to get one.
//!
//! It is aws-lc-rs, because ring has no ML-KEM. With it teapot's own TLS uses
//! the post-quantum key exchange X25519MLKEM768 with every peer that has it, as
//! a browser does, so traffic through teapot is not weaker against someone who
//! records it now and decrypts it later. (Impersonated connections do not come
//! here: `BoringSSL` makes them, and offers the same group.)
//!
//! # What is offered
//!
//! rustls's defaults, unchanged; the tests here pin them, so a rustls update
//! that changes them is a decision and not a surprise.
//!
//! - Groups, in order: X25519MLKEM768, P-384, X25519, P-256. The last three are
//!   what teapot offered before, so every server it reached it still reaches.
//! - The first `ClientHello` carries key shares for X25519MLKEM768 and P-384. A
//!   TLS 1.3 server that has neither asks for another with a
//!   `HelloRetryRequest`, one more round trip. That is a server with only
//!   X25519 or only P-256. P-384 is the classical share since rustls 0.23.49.
//!   The engine remembers what such a site took and puts it in the place of P-384
//!   in the next `ClientHello` (bn-ex1qn, `tls::kx_hints` in teapot-engine).
//! - As a server, rustls takes the strongest group the client supports, even
//!   when the client sent no key share for it: a client with P-384 and no
//!   post-quantum group gets P-384, after a `HelloRetryRequest` if needed.
//!
//! # Which signatures are accepted
//!
//! In a server's certificate chain, and from the server in the handshake:
//!
//! - as with ring: ECDSA P-256 and P-384 with SHA-256 or SHA-384, Ed25519, and
//!   RSA (PKCS #1 v1.5 and PSS) with SHA-256, SHA-384 or SHA-512 and a key of
//!   2048 to 8192 bits;
//! - new with aws-lc-rs: ECDSA P-256 and P-384 with SHA-512, ECDSA P-521 with
//!   SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87. The
//!   `ClientHello` offers `ECDSA_NISTP521_SHA512` and the three `ML_DSA_*`
//!   schemes for them.
//!
//! The new ones stay, and that is a decision (bn-3mmjy). They are strong
//! standard algorithms, and private PKIs use P-521 and SHA-512: with ring
//! teapot could not connect to those sites. They widen what is a valid
//! signature and not who is trusted: a chain must still end at a root the user
//! trusts and be for the right name, every signature is checked, and an
//! out-of-band server is still known by its exact pin. SHA-1 and RSA keys
//! under 2048 bits are refused, as before.
//!
//! The tests here pin both lists exactly. `upstream_signatures` in
//! teapot-engine's lab tests holds the rules above against real handshakes.
//!
//! # Never the process default
//!
//! asupersync's `tls` feature links rustls's ring provider too. With two
//! providers linked rustls cannot choose a process default and panics when one
//! is needed, and asupersync's own TLS builders fall back to ring, silently
//! without the post-quantum group. So nothing in teapot may rely on a default:
//! no `ClientConfig::builder()`, no `TlsConnectorBuilder`.

use std::sync::{Arc, LazyLock};

use rustls::crypto::CryptoProvider;

/// The crypto provider for a rustls configuration (see the crate docs).
///
/// One shared value for the whole process. A test that needs another random
/// source or fewer groups clones it: `(*teapot_tls::provider()).clone()`.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    Arc::clone(&PROVIDER)
}

#[cfg(test)]
mod tests;
