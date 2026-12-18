//! bn-32o40 (review cr-2fwf2e th-1nowxa): a client that must never hold a
//! cookie, a browser visit's browser.
//!
//! When an exchange's
//! [`ExchangeParts::client_cookies`](super::driver::ExchangeParts) is set,
//! the driver removes every `Set-Cookie` and `Set-Cookie2` from each
//! response head and trailer section at the moment it writes it to the
//! client, after every stage (session learning, rules, Lua hooks, the
//! intercept editor, a body-phase edit) and on every path: a forwarded
//! final head (buffered or streamed), an interim `1xx`, a protocol switch
//! (`101`, a WebSocket handshake), and a local reply (a stage's, a hook's,
//! a refusal, a `502`). A downstream HTTP/2 client is written from those
//! same bytes. The flow keeps the response as received; the response sent
//! is the filtered one, tagged [`COOKIES_WITHHELD`].

use std::sync::atomic::{AtomicU64, Ordering};

use teapot_core::flow::Headers;

/// The tag of a flow whose response cookies the client never got.
pub const COOKIES_WITHHELD: &str = "visit-cookies-withheld";

/// The response header names removed.
const NAMES: [&[u8]; 2] = [b"set-cookie", b"set-cookie2"];

/// The filter of one listener, with its count.
#[derive(Debug, Default)]
pub struct ClientCookies {
    withheld: AtomicU64,
}

impl ClientCookies {
    /// A filter that has withheld nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes the cookie headers from `headers`; true (and counted) when
    /// there was one.
    pub fn strip(&self, headers: &mut Headers) -> bool {
        let removed: usize = NAMES.iter().map(|name| headers.remove_all(name)).sum();
        if removed > 0 {
            self.withheld.fetch_add(1, Ordering::Relaxed);
        }
        removed > 0
    }

    /// How many heads or trailer sections had a cookie removed.
    #[must_use]
    pub fn withheld(&self) -> u64 {
        self.withheld.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cookie_header_goes_whatever_its_case() {
        let mut headers = Headers::default();
        headers.push(b"Set-Cookie", b"a=1");
        headers.push(b"set-cookie", b"b=2");
        headers.push(b"SET-COOKIE2", b"c=3");
        headers.push(b"content-type", b"text/html");
        let filter = ClientCookies::new();
        assert!(filter.strip(&mut headers));
        assert!(!headers.contains(b"set-cookie"));
        assert!(!headers.contains(b"set-cookie2"));
        assert!(headers.contains(b"content-type"));
        assert!(!filter.strip(&mut headers));
        assert_eq!(filter.withheld(), 1);
    }
}
