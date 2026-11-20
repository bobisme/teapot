//! Where a request goes, as a URL: from the flow's destination and the
//! request target, or from the target alone when it is absolute.

use teapot_core::flow::{Destination, Scheme};

use super::msg::{Line, Msg};

/// The URL of a request and, when the URL cannot carry the target exactly,
/// the target to send instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Where {
    /// The URL to connect to.
    pub url: Vec<u8>,
    /// The exact request target when it differs from the URL's path and
    /// query (a space, a `#`, a non-ASCII byte, `*`, an absolute-form target).
    pub request_target: Option<Vec<u8>>,
    /// True when the scheme or host was a guess (no destination was recorded).
    pub guessed: bool,
}

/// Why no URL can stand for the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoUrl {
    /// The start line was not captured.
    NoStartLine,
    /// The target names a tunnel (`CONNECT host:port`), not a resource.
    Tunnel,
    /// Neither a destination nor a `Host` header says where it went.
    NoHost,
}

impl std::fmt::Display for NoUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoStartLine => "the request line was not captured",
            Self::Tunnel => "a CONNECT request opens a tunnel and has no URL",
            Self::NoHost => "neither the destination nor a Host header names the server",
        })
    }
}

fn default_port(scheme: Scheme) -> u16 {
    if scheme == Scheme::Https { 443 } else { 80 }
}

/// `scheme://host[:port]` for a destination; IPv6 literals in brackets.
#[must_use]
pub fn origin(dest: &Destination) -> Vec<u8> {
    let host = if dest.host.contains(':') && !dest.host.starts_with('[') {
        format!("[{}]", dest.host)
    } else {
        dest.host.clone()
    };
    if dest.port == default_port(dest.scheme) {
        format!("{}://{host}", dest.scheme).into_bytes()
    } else {
        format!("{}://{host}:{}", dest.scheme, dest.port).into_bytes()
    }
}

/// True for a target that is safe in a URL given to a command-line tool as it
/// stands: URL characters only, and no `#` (which a URL parser cuts off).
#[must_use]
pub fn is_clean(target: &[u8]) -> bool {
    target
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"-._~:/?@!$&'()*+,;=%[]".contains(&b))
}

/// True for an absolute-form target (`http://` or `https://`).
#[must_use]
pub fn is_absolute(target: &[u8]) -> bool {
    let lower: Vec<u8> = target.iter().take(8).map(u8::to_ascii_lowercase).collect();
    lower.starts_with(b"http://") || lower.starts_with(b"https://")
}

/// The URL of `request` (a request [`Msg`]) at `destination`.
///
/// # Errors
///
/// [`NoUrl`] when the request has no start line, is a `CONNECT`, or nothing
/// says which server it went to.
pub fn locate(request: &Msg, destination: Option<&Destination>) -> Result<Where, NoUrl> {
    let Line::Request { method, target, .. } = &request.line else {
        return Err(NoUrl::NoStartLine);
    };
    let (base, guessed) = if let Some(d) = destination {
        (origin(d), false)
    } else if let Some(host) = request.headers.get(b"host") {
        let mut base = b"http://".to_vec();
        base.extend_from_slice(host);
        (base, true)
    } else if is_absolute(target) {
        (Vec::new(), false)
    } else {
        return Err(NoUrl::NoHost);
    };
    if method.eq_ignore_ascii_case(b"CONNECT") && !target.starts_with(b"/") && !is_absolute(target)
    {
        return Err(NoUrl::Tunnel);
    }
    if is_absolute(target) {
        return Ok(if is_clean(target) {
            Where {
                url: target.clone(),
                request_target: None,
                guessed: false,
            }
        } else {
            Where {
                url: if base.is_empty() {
                    target.clone()
                } else {
                    base
                },
                request_target: Some(target.clone()),
                guessed,
            }
        });
    }
    if target.starts_with(b"/") && is_clean(target) {
        let mut url = base;
        url.extend_from_slice(target);
        return Ok(Where {
            url,
            request_target: None,
            guessed,
        });
    }
    // `*`, a path with a space or a `#`, bytes outside ASCII: the URL names
    // the server and the target travels separately.
    Ok(Where {
        url: base,
        request_target: Some(target.clone()),
        guessed,
    })
}

/// The query of a URL or origin-form target, split into raw `(name, value)`
/// pairs (still percent-encoded). A pair without `=` has `None`.
#[must_use]
pub fn query_pairs(url: &[u8]) -> Vec<(&[u8], Option<&[u8]>)> {
    let Some(start) = url.iter().position(|&b| b == b'?') else {
        return Vec::new();
    };
    let rest = &url[start + 1..];
    let end = rest.iter().position(|&b| b == b'#').unwrap_or(rest.len());
    rest[..end]
        .split(|&b| b == b'&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            pair.iter()
                .position(|&b| b == b'=')
                .map_or((pair, None), |i| (&pair[..i], Some(&pair[i + 1..])))
        })
        .collect()
}

/// Percent-decodes `text` (and `+` as a space when `plus`), leniently: a bad
/// escape stays as it is.
#[must_use]
pub fn percent_decode(text: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'%' if i + 2 < text.len()
                && hex(text[i + 1]).is_some()
                && hex(text[i + 2]).is_some() =>
            {
                let high = hex(text[i + 1]).unwrap_or(0);
                let low = hex(text[i + 2]).unwrap_or(0);
                out.push(high << 4 | low);
                i += 3;
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

const fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}
