//! Joining a found reference to the document's URL.
//!
//! The same rule the HTML link extractor (`core/html`, bn-4914) uses: the
//! `url` crate's WHATWG join, `http` and `https` only, a host required, the
//! fragment dropped. Kept here so discovery has no dependency on `html`; if
//! bn-4914 has an identical helper the lead can make one of them call the
//! other.

use url::Url;

/// Longest URL accepted, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// `reference` resolved against `base`, or `None` when it is not an `http` or
/// `https` URL with a host, is empty, or is longer than [`MAX_URL_LEN`].
#[must_use]
pub fn join_http(base: &Url, reference: &str) -> Option<Url> {
    let reference = reference.trim();
    if reference.is_empty() || reference.len() > MAX_URL_LEN {
        return None;
    }
    let mut url = base.join(reference).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    url.set_fragment(None);
    if url.as_str().len() > MAX_URL_LEN {
        return None;
    }
    Some(url)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://example.test/app/main.js").unwrap()
    }

    #[test]
    fn joins_and_filters() {
        let b = base();
        assert_eq!(
            join_http(&b, "/api/x#f").unwrap().as_str(),
            "https://example.test/api/x"
        );
        assert_eq!(
            join_http(&b, "y").unwrap().as_str(),
            "https://example.test/app/y"
        );
        assert_eq!(
            join_http(&b, "//cdn.test/a").unwrap().as_str(),
            "https://cdn.test/a"
        );
        assert!(join_http(&b, "javascript:alert(1)").is_none());
        assert!(join_http(&b, "mailto:a@b.test").is_none());
        assert!(join_http(&b, "data:text/plain,hi").is_none());
        assert!(join_http(&b, "").is_none());
        assert!(join_http(&b, &format!("/{}", "a".repeat(MAX_URL_LEN))).is_none());
    }
}
