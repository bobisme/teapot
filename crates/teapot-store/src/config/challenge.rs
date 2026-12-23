//! The `[challenge]` config section.
//!
//! Plan 9.4: `host-limit` (consecutive blocked responses
//! after which a job stops work on a host, default 3; bn-175c) and
//! `signatures` (extra signatures as data, [`SignatureEntry`], converted to
//! `teapot_core::challenge::Signature`; bn-1jao).
//!
//! ```toml
//! [challenge]
//! # Off by default. true switches an in-scope host from native to
//! # impersonate after its first challenge; that backend sends GET and HEAD
//! # only, no bodies, over HTTP/1.
//! auto-impersonate = false
//! # Let jobs pause for one contained browser clearance solve and one retry.
//! solve = true
//! # A job stops work on a host after this many blocked responses in a row
//! # (a challenge or an egress-blocked connect).
//! host-limit = 3
//! # The longest a response that may be a challenge is held back while its
//! # first body bytes arrive, in milliseconds.
//! prefix-wait-ms = 200
//! # Cookie names a matched vendor may earn on a later browser request.
//! # Entries extend the bundled names; they never replace them.
//! clearance-cookies = { cloudflare = ["teapot_clearance"] }
//!
//! # Extra signatures: added to the bundled ones, never replacing one. At
//! # most 64 here (and 64 per script; 250 user signatures in all, 256 with
//! # the 6 bundled). A signature with a body needs a status set. The words
//! # are those of Lua's t.challenge.signature, with `-` for `_`.
//! [[challenge.signatures]]
//! id = "acme-wall"
//! vendor = "acme"
//! status = [403]
//! body = "acme shield"
//! prefix-bytes = 512
//! header = { name = "x-acme", value = "blocked*" }  # optional
//! ```
//!
//! `prefix-wait-ms` bounds the prefix phase of the classify stage
//! (`teapot_engine::challenge`): only a response whose status a loaded
//! signature could match, and that status and headers alone do not decide,
//! is held, and never longer than this, nor past the first 16 KiB of its
//! body.
//!
//! Owner: bn-175c; bn-1jao adds `signatures`. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use teapot_core::challenge::{
    DEFAULT_PREFIX_BYTES, HeaderMatch, MAX_USER_PER_SOURCE, Signature, is_bundled_id,
};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Section `challenge` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Challenge {
    // M6 (notes/m6-layout.md): challenge settings.
    // bn-2m4t: Configured clearance-cookie names.
    /// Extra cookie names which may be captured after a challenge from the
    /// named vendor. These extend, rather than replace, the bundled mapping.
    pub clearance_cookies: Option<BTreeMap<String, Vec<String>>>,
    // bn-1mm4: Automatic backend choice.
    /// Switch an in-scope host from native to impersonate after its first
    /// challenge. On by the adopted M6 product decision.
    pub auto_impersonate: Option<bool>,
    // bn-33km: Job clearance settings, if enabled by the product decision.
    /// Let jobs run one contained browser solve and one retry per challenge.
    pub solve: Option<bool>,
    /// Consecutive blocked responses from one host after which a job stops
    /// work on that host.
    pub host_limit: Option<u64>,
    /// The longest a possible challenge is held for its body prefix, in
    /// milliseconds.
    pub prefix_wait_ms: Option<u64>,
    // bn-1jao: `signatures` (a list of [`SignatureEntry`]).
    /// Extra signatures, added to the bundled ones (never replacing one:
    /// an id of a bundled signature is refused). Each is checked on open
    /// ([`Challenge::signature_problems`]).
    pub signatures: Option<Vec<SignatureEntry>>,
}

/// One `[[challenge.signatures]]` table, with kebab-case keys.
///
/// The words are those of Lua's `t.challenge.signature` (`prefix-bytes`
/// where Lua has `prefix_bytes`). Converts into the core [`Signature`]; the
/// core type's own serde (used by the bundled data) is unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SignatureEntry {
    /// Unique id.
    pub id: String,
    /// Vendor slug (the tag is `challenge:<vendor>`).
    pub vendor: String,
    /// Status codes it applies to; required with `body`.
    #[serde(default)]
    pub status: Option<Vec<u16>>,
    /// A header condition.
    #[serde(default)]
    pub header: Option<HeaderEntry>,
    /// A regex over the start of the body.
    #[serde(default)]
    pub body: Option<String>,
    /// How many body bytes `body` may read (default 2048).
    #[serde(default)]
    pub prefix_bytes: Option<usize>,
}

/// The `header = { name, value }` of a [`SignatureEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderEntry {
    /// The header name.
    pub name: String,
    /// A glob over its value.
    pub value: String,
}

impl SignatureEntry {
    /// The core signature this entry describes.
    #[must_use]
    pub fn to_core(&self) -> Signature {
        Signature {
            id: self.id.clone(),
            vendor: self.vendor.clone(),
            status: self
                .status
                .as_ref()
                .map(|codes| codes.iter().copied().collect::<BTreeSet<u16>>()),
            header: self.header.as_ref().map(|h| HeaderMatch {
                name: h.name.clone(),
                value: h.value.clone(),
            }),
            body_prefix: self.body.clone(),
            prefix_bytes: self.prefix_bytes.unwrap_or(DEFAULT_PREFIX_BYTES),
        }
    }
}

impl Section for Challenge {
    const NAME: &'static str = "challenge";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "challenge.auto-impersonate",
            "boolean",
            Some("false"),
            AtStart,
            "Switch an in-scope host from native to impersonate after its first challenge (GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS, HTTP/1); off by default, the first challenge prints the command for one host; restart the engine after changing it",
        ),
        KeyInfo::new(
            "challenge.solve",
            "boolean",
            Some("true"),
            AtStart,
            "Pause an eligible job for one contained Chromium clearance solve and one retry; image CAPTCHAs are not solved",
        ),
        KeyInfo::new(
            "challenge.host-limit",
            "integer",
            Some("3"),
            AtStart,
            "Blocked responses in a row (a challenge or an egress-blocked connect) after which a job stops work on that host",
        )
        .range(HOST_LIMIT.0, HOST_LIMIT.1),
        KeyInfo::new(
            "challenge.prefix-wait-ms",
            "integer",
            Some("200"),
            AtStart,
            "Milliseconds a response that may be a challenge is held while the first 16 KiB of its body arrive",
        )
        .range(PREFIX_WAIT_MS.0, PREFIX_WAIT_MS.1),
        KeyInfo::new(
            "challenge.clearance-cookies",
            "map",
            Some("{}"),
            AtStart,
            "Extra exact cookie names accepted after a challenge, keyed by challenge vendor; entries extend bundled names",
        ),
        // bn-1jao: signatures.
        KeyInfo::new(
            "challenge.signatures",
            "table-list",
            Some("[]"),
            AtStart,
            "Extra challenge signatures, at most 64 here and 64 per script, 250 user signatures in all (256 with the 6 bundled), added to the bundled ones (never replacing one); written [[challenge.signatures]]",
        ),
        KeyInfo::new(
            "challenge.signatures[].id",
            "string",
            None,
            AtStart,
            "Unique id, 1 to 32 bytes of a-z, 0-9 and -; required",
        ),
        KeyInfo::new(
            "challenge.signatures[].vendor",
            "string",
            None,
            AtStart,
            "Vendor, same alphabet; the tag is challenge:<vendor>; required",
        ),
        KeyInfo::new(
            "challenge.signatures[].status",
            "string-list",
            None,
            AtStart,
            "Status codes 100 to 599 it applies to, written as integers; required with body",
        ),
        KeyInfo::new(
            "challenge.signatures[].header",
            "table-list",
            None,
            AtStart,
            "A header condition, written header = { name = \"x\", value = \"glob*\" } (one table, not a list)",
        ),
        KeyInfo::new(
            "challenge.signatures[].header.name",
            "string",
            None,
            AtStart,
            "The header name, any case",
        ),
        KeyInfo::new(
            "challenge.signatures[].header.value",
            "string",
            None,
            AtStart,
            "A glob over the value: * is any run of bytes, ? one byte",
        ),
        KeyInfo::new(
            "challenge.signatures[].body",
            "string",
            None,
            AtStart,
            "A regex over the start of the body, ASCII case-insensitive, at most 1024 bytes; needs status",
        ),
        KeyInfo::new(
            "challenge.signatures[].prefix-bytes",
            "integer",
            Some("2048"),
            AtStart,
            "How many body bytes body may read, 1 to 16384",
        )
        .range(1, 16_384),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve().map(drop).map_err(|e| e.to_string())?;
        self.clearance_cookie_names()?;
        self.signature_problems()
            .into_iter()
            .next()
            .map_or(Ok(()), Err)
    }
}

/// A value in section `challenge` out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("challenge.{key} must be between {min} and {max}")]
pub struct BadChallengeConfig {
    /// The key.
    pub key: &'static str,
    /// The least allowed value.
    pub min: u64,
    /// The largest allowed value.
    pub max: u64,
}

/// The settings with defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeConfig {
    /// Whether the first challenge may switch an in-scope native host to
    /// the impersonate backend.
    pub auto_impersonate: bool,
    /// Whether eligible jobs may run one contained browser clearance solve.
    pub solve: bool,
    /// Consecutive blocked responses that stop a job's work on a host.
    pub host_limit: u32,
    /// The longest a possible challenge is held for its body prefix.
    pub prefix_wait: Duration,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            auto_impersonate: false,
            solve: true,
            host_limit: 3,
            prefix_wait: Duration::from_millis(200),
        }
    }
}

const HOST_LIMIT: (u64, u64) = (1, 1_000);
const PREFIX_WAIT_MS: (u64, u64) = (1, 5_000);

impl Challenge {
    /// Cookie names accepted after a challenge, keyed by vendor.
    ///
    /// Configured entries extend the bundled mapping. Both vendor and cookie
    /// names are deliberately narrow and bounded because they are used to
    /// select credential-bearing request fields.
    ///
    /// # Errors
    ///
    /// Returns an error when a vendor or cookie name is malformed, a vendor
    /// has no cookie names, or the configured mapping exceeds its bounds.
    pub fn clearance_cookie_names(&self) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
        let mut names = BTreeMap::<String, BTreeSet<String>>::from([
            ("akamai".to_owned(), BTreeSet::from(["_abck".to_owned()])),
            (
                "cloudflare".to_owned(),
                BTreeSet::from(["cf_clearance".to_owned()]),
            ),
            (
                "datadome".to_owned(),
                BTreeSet::from(["datadome".to_owned()]),
            ),
            ("imperva".to_owned(), BTreeSet::from(["reese84".to_owned()])),
            ("perimeterx".to_owned(), BTreeSet::from(["_px3".to_owned()])),
        ]);
        let Some(extra) = &self.clearance_cookies else {
            return Ok(names);
        };
        if extra.len() > 64 {
            return Err("challenge.clearance-cookies has more than 64 vendors".to_owned());
        }
        for (vendor, cookies) in extra {
            if !slug(vendor) {
                return Err(format!(
                    "challenge.clearance-cookies vendor `{}` must be 1 to 32 bytes of a-z, 0-9 and -",
                    vendor.escape_default()
                ));
            }
            if cookies.is_empty() || cookies.len() > 64 {
                return Err(format!(
                    "challenge.clearance-cookies.{vendor} must contain 1 to 64 names"
                ));
            }
            let entry = names.entry(vendor.clone()).or_default();
            for cookie in cookies {
                if !cookie_name(cookie) {
                    return Err(format!(
                        "challenge.clearance-cookies.{vendor} contains an invalid cookie name"
                    ));
                }
                entry.insert(cookie.clone());
            }
        }
        Ok(names)
    }

    /// Everything wrong with `signatures`, one line each, naming the key and
    /// the index (`challenge.signatures[2]: ...`): more than 64, a signature
    /// the user checks refuse, an id twice or the id of a bundled one.
    #[must_use]
    pub fn signature_problems(&self) -> Vec<String> {
        let core = self.core_signatures();
        Self::problems_of(&core)
    }

    /// The configured signatures as core signatures (none when absent).
    #[must_use]
    pub fn core_signatures(&self) -> Vec<Signature> {
        self.signatures.as_ref().map_or_else(Vec::new, |list| {
            list.iter().map(SignatureEntry::to_core).collect()
        })
    }

    fn problems_of(list: &[Signature]) -> Vec<String> {
        if list.is_empty() {
            return Vec::new();
        }
        let mut problems = Vec::new();
        if list.len() > MAX_USER_PER_SOURCE {
            problems.push(format!(
                "challenge.signatures has {} entries, at most {MAX_USER_PER_SOURCE} are allowed",
                list.len()
            ));
            return problems;
        }
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, s) in list.iter().enumerate() {
            if let Err(e) = s.check_user() {
                problems.push(format!("challenge.signatures[{i}]: {e}"));
            }
            if is_bundled_id(&s.id) {
                problems.push(format!(
                    "challenge.signatures[{i}]: id `{}` is the id of a bundled signature; a user signature never replaces one, choose another id",
                    s.id.escape_default()
                ));
            }
            if let Some(first) = seen.insert(&s.id, i) {
                problems.push(format!(
                    "challenge.signatures[{i}]: id `{}` is also used by challenge.signatures[{first}]",
                    s.id.escape_default()
                ));
            }
        }
        problems
    }

    /// The settings, with defaults for absent keys.
    ///
    /// # Errors
    ///
    /// [`BadChallengeConfig`] for a value out of its range.
    pub fn resolve(&self) -> Result<ChallengeConfig, BadChallengeConfig> {
        let check = |key, value: Option<u64>, default: u64, (min, max): (u64, u64)| {
            let value = value.unwrap_or(default);
            if (min..=max).contains(&value) {
                Ok(value)
            } else {
                Err(BadChallengeConfig { key, min, max })
            }
        };
        let host_limit = check("host-limit", self.host_limit, 3, HOST_LIMIT)?;
        let wait = check("prefix-wait-ms", self.prefix_wait_ms, 200, PREFIX_WAIT_MS)?;
        Ok(ChallengeConfig {
            auto_impersonate: self.auto_impersonate.unwrap_or(false),
            solve: self.solve.unwrap_or(true),
            host_limit: u32::try_from(host_limit).unwrap_or(u32::MAX),
            prefix_wait: Duration::from_millis(wait),
        })
    }
}

fn slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn cookie_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_keys_take_the_defaults_and_ranges_hold() {
        assert_eq!(
            Challenge::default().resolve(),
            Ok(ChallengeConfig::default())
        );
        let set = Challenge {
            clearance_cookies: None,
            auto_impersonate: Some(false),
            solve: Some(false),
            host_limit: Some(5),
            prefix_wait_ms: Some(50),
            signatures: None,
        };
        assert_eq!(
            set.resolve(),
            Ok(ChallengeConfig {
                auto_impersonate: false,
                solve: false,
                host_limit: 5,
                prefix_wait: Duration::from_millis(50),
            })
        );
        for bad in [
            Challenge {
                host_limit: Some(0),
                ..Challenge::default()
            },
            Challenge {
                prefix_wait_ms: Some(0),
                ..Challenge::default()
            },
            Challenge {
                prefix_wait_ms: Some(60_000),
                ..Challenge::default()
            },
        ] {
            assert!(bad.resolve().is_err(), "{bad:?}");
        }
        let parsed: Challenge = toml::from_str(
            "auto-impersonate = false\nsolve = false\nhost-limit = 4\nprefix-wait-ms = 100\n",
        )
        .expect("parse");
        assert_eq!(parsed.auto_impersonate, Some(false));
        assert_eq!(parsed.solve, Some(false));
        assert_eq!(parsed.host_limit, Some(4));
        assert!(toml::from_str::<Challenge>("host-limt = 4\n").is_err());
    }

    fn parse(text: &str) -> Challenge {
        toml::from_str(text).expect("parse")
    }

    #[test]
    fn signatures_parse_and_are_checked_with_their_index() {
        let ok = parse(
            r#"
[[signatures]]
id = "acme-wall"
vendor = "acme"
status = [403]
body = "acme shield"
prefix-bytes = 512

[[signatures]]
id = "acme-header"
vendor = "acme"
header = { name = "x-acme", value = "blocked*" }
"#,
        );
        assert_eq!(ok.signatures.as_ref().map(Vec::len), Some(2));
        assert_eq!(ok.signature_problems(), Vec::<String>::new());
        let core = ok.core_signatures();
        assert_eq!(core[0].body_prefix.as_deref(), Some("acme shield"));
        assert_eq!(core[0].prefix_bytes, 512);
        assert_eq!(core[0].status, Some([403].into()));
        assert_eq!(core[1].prefix_bytes, DEFAULT_PREFIX_BYTES);
        assert_eq!(
            core[1].header.as_ref().map(|h| h.name.as_str()),
            Some("x-acme")
        );
        assert_eq!(ok.check_range(), Ok(()));

        // A body signature without a status, a bundled id, a twin, a bad regex.
        let bad = parse(
            r#"
[[signatures]]
id = "a"
vendor = "acme"
body = "x"
[[signatures]]
id = "cloudflare-mitigated"
vendor = "acme"
header = { name = "x", value = "*" }
[[signatures]]
id = "b"
vendor = "acme"
status = [403]
body = "("
[[signatures]]
id = "b"
vendor = "acme"
header = { name = "x", value = "*" }
"#,
        );
        let problems = bad.signature_problems();
        assert!(
            problems[0].starts_with("challenge.signatures[0]: "),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("[1]") && p.contains("bundled"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("[2]") && p.contains("compile"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("[3]") && p.contains("[2]"))
        );
        assert!(bad.check_range().is_err());

        let many = Challenge {
            signatures: Some(
                (0..65)
                    .map(|i| SignatureEntry {
                        id: format!("s{i}"),
                        vendor: "v".into(),
                        status: None,
                        header: Some(HeaderEntry {
                            name: "x".into(),
                            value: "*".into(),
                        }),
                        body: None,
                        prefix_bytes: Some(64),
                    })
                    .collect(),
            ),
            ..Challenge::default()
        };
        assert!(many.signature_problems()[0].contains("at most 64"));
        // An unknown key inside a signature is refused, and the snake_case
        // spellings of the core type and of Lua are not config keys.
        for key in ["body_prefix", "prefix_bytes", "bodyy"] {
            let text = format!("[[signatures]]\nid = \"a\"\nvendor = \"b\"\n{key} = 1\n");
            let error = toml::from_str::<Challenge>(&text).expect_err(key);
            assert!(error.to_string().contains(key), "{error}");
        }
    }

    #[test]
    fn clearance_cookie_names_extend_defaults_and_are_bounded() {
        let section = parse(
            r#"clearance-cookies = { cloudflare = ["teapot_clearance"], acme = ["acme_ok"] }"#,
        );
        let names = section.clearance_cookie_names().expect("valid names");
        assert_eq!(
            names["cloudflare"],
            BTreeSet::from(["cf_clearance".to_owned(), "teapot_clearance".to_owned()])
        );
        assert_eq!(names["acme"], BTreeSet::from(["acme_ok".to_owned()]));
        for text in [
            r#"clearance-cookies = { "CloudFlare" = ["ok"] }"#,
            r"clearance-cookies = { cloudflare = [] }",
            r#"clearance-cookies = { cloudflare = ["bad name"] }"#,
        ] {
            assert!(parse(text).check_range().is_err(), "{text}");
        }
    }
}
