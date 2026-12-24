//! What to tell the user when a server chose something the browser offers and
//! teapot cannot use.

use rustls::client::Offer;
use rustls::{CipherSuite, PeerIncompatible};

/// The message for the product; every other error keeps rustls's text.
pub fn explain(error: &PeerIncompatible) -> String {
    let PeerIncompatible::UnusableOffer(offer) = error else {
        return format!("{error:?}");
    };
    let what = match *offer {
        Offer::CipherSuite(suite) => {
            let name = CipherSuite::from(suite).as_str().unwrap_or("unknown");
            return format!(
                "the server chose the cipher suite {name} ({suite:04x}), which the browser offers \
                 and teapot cannot use; if the server also has a newer one, it works with \
                 impersonation turned off for this host"
            );
        }
        Offer::Extension(number) => format!("answered the TLS extension {number}"),
        Offer::Group(number) => format!("chose the key exchange group {number:04x}"),
        Offer::SignatureScheme(number) => format!("signed with the algorithm {number:04x}"),
        Offer::CertificateCompression(number) => {
            format!("compressed its certificate with the algorithm {number}")
        }
        _ => format!("chose {offer:?}"),
    };
    format!(
        "the server {what}, which the browser offers and teapot cannot use; try impersonation \
         turned off for this host"
    )
}
