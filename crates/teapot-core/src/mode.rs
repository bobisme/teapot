//! Listener modes.
//!
//! Plan 3.1, 7.1: `Mode { Regular, Reverse { target },
//! Upstream { proxy }, Socks5 }`, parsed and validated once from `--mode` and
//! `proxy.mode` (`reverse:https://host:port`, `upstream:http://host:port`;
//! http or https for reverse, http for upstream, host required, no path but
//! `/`), with errors that name the expected form. Changing the mode needs a
//! restart.
//!
//! A port that the URL leaves out is the scheme's own (80 or 443), so
//! `reverse:https://target` means `target:443`. A URL with a user name, a
//! password, a query or a fragment is refused: an upstream proxy's
//! credentials come only from `TEAPOT_UPSTREAM_PROXY_AUTH` (plan 6.3, 13),
//! never from a setting that lands in `config.toml` or the audit log.
//!
//! Owner: bn-ouw4 (M4, notes/m4-layout.md).

use std::fmt;
use std::str::FromStr;

use url::Url;

use crate::userinfo;

/// The forms [`Mode`] parses, for messages.
pub const EXPECTED_FORMS: &str =
    "regular, reverse:<http(s)://host[:port]>, upstream:<http://host[:port]>, or socks5";

/// Where a listener sends what it accepts (plan 3.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Mode {
    /// An ordinary forward proxy: the client names the destination. The
    /// default.
    #[default]
    Regular,
    /// Every request goes to one target, whatever the client asked for.
    Reverse {
        /// The target: scheme `http` or `https`, a host, no path.
        target: Url,
    },
    /// Every upstream connection goes through another HTTP proxy.
    Upstream {
        /// The proxy: scheme `http`, a host, no path.
        proxy: Url,
    },
    /// A SOCKS5 listener: the client names a TCP destination.
    Socks5,
}

/// Why a mode string was refused. The message names the form expected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModeError {
    /// The word before the first `:` is not a mode.
    #[error("{given:?} is not a listener mode; use one of: {EXPECTED_FORMS}")]
    UnknownMode {
        /// What was written.
        given: String,
    },
    /// `reverse` or `upstream` with nothing after it.
    #[error("{mode} needs a URL: {form}")]
    MissingUrl {
        /// The mode word.
        mode: &'static str,
        /// The form it takes.
        form: &'static str,
    },
    /// A mode that takes no URL with something after it.
    #[error("{mode} takes no URL (got {given:?}); use one of: {EXPECTED_FORMS}")]
    UnexpectedUrl {
        /// The mode word.
        mode: &'static str,
        /// What followed.
        given: String,
    },
    /// The URL does not parse.
    #[error("{mode}:{given} is not a URL ({why}); expected {form}")]
    BadUrl {
        /// The mode word.
        mode: &'static str,
        /// What was written after the colon.
        given: String,
        /// The parser's reason.
        why: String,
        /// The form it takes.
        form: &'static str,
    },
    /// The scheme is not one this mode takes.
    #[error("{mode} takes a {allowed} URL, not {scheme}://; expected {form}")]
    BadScheme {
        /// The mode word.
        mode: &'static str,
        /// What the scheme was.
        scheme: String,
        /// The schemes the mode takes, in words.
        allowed: &'static str,
        /// The form it takes.
        form: &'static str,
    },
    /// No host, or none that can be dialled.
    #[error("{mode}:{given} has no host; expected {form}")]
    NoHost {
        /// The mode word.
        mode: &'static str,
        /// What was written after the colon.
        given: String,
        /// The form it takes.
        form: &'static str,
    },
    /// A path other than `/`, a query, a fragment or credentials.
    #[error("{mode}:{given} has {extra}; expected {form}")]
    Extra {
        /// The mode word.
        mode: &'static str,
        /// What was written after the colon.
        given: String,
        /// What is there that must not be.
        extra: &'static str,
        /// The form it takes.
        form: &'static str,
    },
}

const REVERSE_FORM: &str =
    "reverse:<http(s)://host[:port]>, such as reverse:https://app.example.test";
const UPSTREAM_FORM: &str =
    "upstream:<http://host[:port]>, such as upstream:http://corp-proxy:3128";

impl Mode {
    /// The mode's word: `regular`, `reverse`, `upstream` or `socks5`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Reverse { .. } => "reverse",
            Self::Upstream { .. } => "upstream",
            Self::Socks5 => "socks5",
        }
    }

    /// True for [`Mode::Regular`].
    #[must_use]
    pub const fn is_regular(&self) -> bool {
        matches!(self, Self::Regular)
    }
}

/// `text` with any user name and password replaced by `***` (bn-24i0): a
/// refused mode string is echoed in messages, and a credential written into
/// it must not be.
///
/// bn-14k3: the user information is read by the one rule of
/// [`crate::userinfo`] (decoded, then judged, then mapped back): with or
/// without a scheme (`regular:alice:pw@h`), in any percent form
/// (`alice%3Apw%40h`, `%2540`, `%5C`), and across a `/` (`http://u:pa/ss@h`).
/// A value too deep in escapes to judge is withheld whole.
#[must_use]
pub fn redact_userinfo(text: &str) -> String {
    let shown = userinfo::replace(text.as_bytes(), b"***");
    String::from_utf8_lossy(&shown).into_owned()
}

/// The scheme a refusal names: `scheme` when `shown` (the string with its
/// user information withheld) still starts with it, else `***` (bn-14k3).
/// `alice:pw@h` parses as the scheme `alice`; naming it would echo the user
/// name the rest of the message withholds.
fn shown_scheme(scheme: &str, shown: &str) -> String {
    let named = shown
        .split_once(':')
        .is_some_and(|(head, _)| head.eq_ignore_ascii_case(scheme));
    if named { scheme } else { "***" }.to_owned()
}

/// Parses and checks the URL after `reverse:` or `upstream:`.
fn parse_url(
    mode: &'static str,
    form: &'static str,
    schemes: &[&str],
    allowed: &'static str,
    given: &str,
) -> Result<Url, ModeError> {
    if given.is_empty() {
        return Err(ModeError::MissingUrl { mode, form });
    }
    // bn-24i0: messages echo the string with any credential redacted.
    let shown = redact_userinfo(given);
    let url = Url::parse(given).map_err(|e| ModeError::BadUrl {
        mode,
        given: shown.clone(),
        why: e.to_string(),
        form,
    })?;
    if !schemes.contains(&url.scheme()) {
        return Err(ModeError::BadScheme {
            mode,
            scheme: shown_scheme(url.scheme(), &shown),
            allowed,
            form,
        });
    }
    if url.host_str().is_none_or(str::is_empty) || url.port_or_known_default().is_none() {
        return Err(ModeError::NoHost {
            mode,
            given: shown,
            form,
        });
    }
    let extra = if !url.username().is_empty() || url.password().is_some() {
        Some(
            "a user name or password (an upstream proxy's credentials come only from TEAPOT_UPSTREAM_PROXY_AUTH)",
        )
    } else if url.query().is_some() {
        Some("a query")
    } else if url.fragment().is_some() {
        Some("a fragment")
    } else if url.path() != "/" {
        Some("a path")
    } else {
        None
    };
    extra.map_or(Ok(url), |extra| {
        Err(ModeError::Extra {
            mode,
            given: shown,
            extra,
            form,
        })
    })
}

impl FromStr for Mode {
    type Err = ModeError;

    fn from_str(text: &str) -> Result<Self, ModeError> {
        let text = text.trim();
        let (word, rest) = match text.split_once(':') {
            Some((word, rest)) => (word, Some(rest)),
            None => (text, None),
        };
        match (word, rest) {
            ("regular", None) => Ok(Self::Regular),
            ("socks5", None) => Ok(Self::Socks5),
            ("regular", Some(rest)) => Err(ModeError::UnexpectedUrl {
                mode: "regular",
                given: redact_userinfo(rest),
            }),
            ("socks5", Some(rest)) => Err(ModeError::UnexpectedUrl {
                mode: "socks5",
                given: redact_userinfo(rest),
            }),
            ("reverse", rest) => Ok(Self::Reverse {
                target: parse_url(
                    "reverse",
                    REVERSE_FORM,
                    &["http", "https"],
                    "http or https",
                    rest.unwrap_or_default(),
                )?,
            }),
            ("upstream", rest) => Ok(Self::Upstream {
                proxy: parse_url(
                    "upstream",
                    UPSTREAM_FORM,
                    &["http"],
                    "http",
                    rest.unwrap_or_default(),
                )?,
            }),
            _ => Err(ModeError::UnknownMode {
                given: redact_userinfo(text),
            }),
        }
    }
}

/// `scheme://host:port`, the port always written, so the text names what is
/// dialled and parses back to the same mode.
fn authority(url: &Url) -> String {
    let port = url.port_or_known_default().unwrap_or_default();
    format!(
        "{}://{}:{port}",
        url.scheme(),
        url.host_str().unwrap_or_default()
    )
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Regular | Self::Socks5 => f.write_str(self.word()),
            Self::Reverse { target } => write!(f, "reverse:{}", authority(target)),
            Self::Upstream { proxy } => write!(f, "upstream:{}", authority(proxy)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Mode, ModeError> {
        text.parse()
    }

    #[test]
    fn valid_strings_parse_and_show_what_is_dialled() {
        for (text, shown) in [
            ("regular", "regular"),
            ("socks5", "socks5"),
            ("reverse:https://target", "reverse:https://target:443"),
            ("reverse:http://target:8080/", "reverse:http://target:8080"),
            (
                "reverse:http://127.0.0.1:9000",
                "reverse:http://127.0.0.1:9000",
            ),
            ("reverse:http://[::1]:9000/", "reverse:http://[::1]:9000"),
            ("upstream:http://corp:3128", "upstream:http://corp:3128"),
            ("upstream:http://corp", "upstream:http://corp:80"),
            (" regular ", "regular"),
        ] {
            let mode = parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(mode.to_string(), shown, "{text}");
            assert_eq!(parse(shown), Ok(mode), "{shown} parses back");
        }
        assert_eq!(Mode::default(), Mode::Regular);
        assert_eq!(parse("reverse:https://t").expect("parse").word(), "reverse");
    }

    #[test]
    fn invalid_strings_are_refused_with_the_expected_form() {
        for (text, must_say) in [
            ("", "one of: regular, reverse"),
            ("forward", "one of: regular, reverse"),
            ("Regular", "one of: regular, reverse"),
            ("regular:http://x", "regular takes no URL"),
            ("socks5:http://x", "socks5 takes no URL"),
            (
                "reverse",
                "reverse needs a URL: reverse:<http(s)://host[:port]>",
            ),
            ("reverse:", "reverse needs a URL"),
            (
                "upstream:",
                "upstream needs a URL: upstream:<http://host[:port]>",
            ),
            ("reverse:target", "is not a URL"),
            ("reverse:ftp://target", "http or https URL, not ftp://"),
            ("reverse:https://target/app", "has a path"),
            ("reverse:https://target/?a=1", "has a query"),
            ("reverse:https://target/#top", "has a fragment"),
            ("reverse:https://me:pw@target/", "user name or password"),
            ("reverse:http://:80/", "is not a URL"),
            (
                "upstream:https://corp:3128",
                "takes a http URL, not https://",
            ),
            (
                "upstream:socks5://corp:1080",
                "takes a http URL, not socks5://",
            ),
            ("upstream:http://corp:3128/x", "has a path"),
            (
                "upstream:http://u:p@corp:3128",
                "TEAPOT_UPSTREAM_PROXY_AUTH",
            ),
            ("upstream:http://corp:99999", "is not a URL"),
        ] {
            let err = parse(text).expect_err(text);
            assert!(err.to_string().contains(must_say), "{text}: {err}");
        }
    }

    /// bn-24i0: a credential written into a mode string is never echoed.
    #[test]
    fn no_refusal_echoes_a_credential() {
        for text in [
            "upstream:http://alice:hunter2-marker@corp:3128",
            "upstream:http://hunter2-marker@corp:3128/x",
            "reverse:https://u:hunter2-marker@t/",
            "upstreem:http://u:hunter2-marker@corp",
            "regular:http://u:hunter2-marker@corp",
            "socks5:http://u:hunter2-marker@corp",
            "upstream:http://u:hunter2-marker@corp:99999",
        ] {
            let message = parse(text).expect_err(text).to_string();
            assert!(!message.contains("hunter2"), "{text}: {message}");
        }
        assert_eq!(redact_userinfo("http://u:pa/ss@h:1"), "http://***@h:1");
        assert_eq!(redact_userinfo("http://h:1/x"), "http://h:1/x");
        assert_eq!(redact_userinfo("no url"), "no url");
    }

    /// bn-14k3: a credential in a mode string with no `://` (or hidden by
    /// a percent form) is never echoed either: the one segment rule of
    /// [`crate::userinfo`] reads the whole string, not only a URL's authority.
    #[test]
    fn no_refusal_echoes_a_credential_without_a_scheme() {
        for text in [
            // The bone's two reproducers.
            "regular:alice:hunter2-marker@h",
            "upstream:alice:hunter2-marker@h:8080",
            // The other words, with and without a scheme.
            "socks5:alice:hunter2-marker@h",
            "reverse:alice:hunter2-marker@h",
            "regular:http://alice:hunter2-marker@h",
            "regular:https:alice:hunter2-marker@h",
            // A user name alone.
            "regular:hunter2-marker@h",
            // An `@` in the password, raw and encoded.
            "regular:alice:hunter2-marker@pa@ss@h",
            "regular:alice:hunter2-marker%40pa%40ss@h",
            // Percent forms: the marker, the slashes before it, any case.
            "regular:alice:hunter2-marker%40h",
            "regular:https:%2F%2Falice:hunter2-marker%40h",
            "regular:https:%2f%2falice:hunter2-marker%40h",
            "upstream:https:%2F%2Falice:hunter2-marker%40h:8080",
            "regular:%5Calice:hunter2-marker@h",
            "regular:a%3Fb:hunter2-marker@h",
            "regular:a%23b:hunter2-marker@h",
            // A word that is no mode: the whole string is echoed.
            "regulaar:alice:hunter2-marker@h",
            "regulaar:https:%2F%2Falice:hunter2-marker%40h",
            // th-1s37qh: a delimiter between the user and the marker, raw
            // and encoded, in every spelling.
            "regular:http://alice:hunter2-marker/ss%40host",
            "regular:http://alice:hunter2-marker%2Fss%40host",
            "regular:http://alice:hunter2-marker%2fss%40host",
            "regular:http://alice:hunter2-marker\\ss%40host",
            "regular:http://alice:hunter2-marker%5Css%40host",
            "regular:http://alice:hunter2-marker?x%40host",
            "regular:http://alice:hunter2-marker%3Fx%40host",
            "regular:http://alice:hunter2-marker#x%40host",
            "regular:http://alice:hunter2-marker%23x%40host",
            "regular:http://alice:hunter2-marker/ss@host",
            "regular:http:\\\\alice:hunter2-marker\\ss@host",
            "upstream:http://alice:hunter2-marker/ss%40host:8080",
            // Encoded colons and markers, twice and three times encoded.
            "regular:alice%3Ahunter2-marker%40h",
            "regular:alice%3ahunter2-marker%40h",
            "regular:alice:hunter2-marker%2540h",
            "regular:alice%253Ahunter2-marker%2540h",
            "regular:https:%252F%252Falice:hunter2-marker%2540h",
            // Still changing after the rounds: withheld whole.
            "regular:alice:hunter2-marker%2525252540h",
            "regular:hunter2-marker%25252525252525",
            // A credential after a path of slashes.
            "regular://///alice:hunter2-marker@h",
            "upstream:http://h:8080/x/alice:hunter2-marker@h",
        ] {
            let message = parse(text).expect_err(text).to_string();
            assert!(!message.contains("hunter2"), "{text}: {message}");
            assert!(!message.contains("alice"), "{text}: {message}");
        }
    }

    /// bn-14k3: what the shared rule shows of a value, and what it leaves.
    #[test]
    fn redact_userinfo_shows_the_marker_and_the_rest() {
        for (text, want) in [
            ("alice:hunter2@h", "***@h"),
            ("alice:hunter2@h:8080", "***@h:8080"),
            ("alice:hunter2%40h", "***%40h"),
            ("alice:hunter2%40H", "***%40H"),
            // A scheme the text did not write is part of the user information.
            ("https:%2F%2Falice:hunter2%40h", "***%40h"),
            ("alice:p@ss:w@rd@h", "***@h"),
            ("http://alice:hunter2@h:1", "http://***@h:1"),
            // A `/` in the password is part of the user information: a word
            // is read to its last marker (round 4).
            ("http://u:pa/ss@h:1", "http://***@h:1"),
            // A `/`, `?` or `#` before the marker is no way out (th-1s37qh).
            ("http://alice:hunter2/ss%40h", "http://***%40h"),
            ("http://alice:hunter2?x%40h", "http://***%40h"),
            // Encoded colons, markers and delimiters; a value still changing
            // after the rounds is withheld whole.
            ("alice%3Ahunter2%40h", "***%40h"),
            ("alice:hunter2%2540h", "***%2540h"),
            ("alice:hunter2%2525252540h", "***"),
            // One word: it is read from its start to its last marker.
            ("http://a:b@h:1/p?q=@x", "http://***@x"),
            ("http://a:b@h:1/p?q=1", "http://***@h:1/p?q=1"),
            // No user information: unchanged, whatever else it holds.
            ("", ""),
            ("regular", "regular"),
            ("no url", "no url"),
            ("http://h:1/x", "http://h:1/x"),
            ("h:8080", "h:8080"),
            ("https:%2F%2Fh%3A8080%2Fx", "https:%2F%2Fh%3A8080%2Fx"),
            ("http://h:1/x?a=b#c", "http://h:1/x?a=b#c"),
        ] {
            assert_eq!(redact_userinfo(text), want, "{text}");
        }
    }

    #[test]
    fn an_unknown_word_lists_every_valid_one() {
        let message = parse("sideways").expect_err("unknown").to_string();
        for word in ["regular", "reverse:", "upstream:", "socks5"] {
            assert!(message.contains(word), "{message}");
        }
    }

    #[test]
    fn no_string_makes_the_parser_panic() {
        for text in [
            "reverse:\0",
            "reverse:http://",
            "reverse:http://[",
            "upstream:http://a b",
            ":::",
            "reverse:reverse:http://x",
            "\u{1f600}",
        ] {
            let _ = parse(text);
        }
    }
}
