//! Section `rules` of `config.toml`: match-and-replace rules (plan 3.1, 6.5).
//!
//! ```toml
//! [[rules]]
//! name = "debug-header"
//! kind = "set-header"
//! filter = "host:app.example.com and path:/api/*"
//! header = "X-Debug"
//! value = "1"
//!
//! [[rules]]
//! name = "no-analytics"
//! kind = "block"
//! filter = "host:analytics.example.com"
//!
//! [[rules]]
//! name = "staging"
//! kind = "map-remote"
//! filter = "host:app.example.com"
//! to = "http://staging.example.com:8080"
//!
//! [[rules]]
//! name = "fixture"
//! kind = "map-local"
//! filter = "path:/config.json"
//! path = "fixtures/config.json"
//! content-type = "application/json"
//!
//! [[rules]]
//! name = "flag-on"
//! kind = "replace"
//! direction = "response"
//! target = "body"
//! pattern = "\"beta\":false"
//! replacement = "\"beta\":true"
//! ```
//!
//! # Keys
//!
//! Every rule has `name` (1 to [`NAME_MAX`] bytes of `a-z 0-9 - _ .`, unique;
//! the flow gets the tag `rule:<name>`), `kind`, and optionally `filter` (the
//! filter language; absent means `in:scope`, so a rule with no filter never
//! touches out-of-scope traffic), `direction` (`request`, `response` or
//! `both`; default `request`), `enabled` (default true) and `order` (lower
//! first; equal orders keep their place in the file). The other keys belong to
//! one kind each, and a key of another kind is refused:
//!
//! | kind | keys | direction |
//! |---|---|---|
//! | `block` | none: a local `403`, nothing is sent | request |
//! | `map-remote` | `to` = `http[s]://host[:port]` | request |
//! | `map-local` | `path`, `status` (200), `content-type` | request |
//! | `set-header` | `header`, `value` (absent: the header is removed) | any |
//! | `replace` | `target` (`body` or `headers`), `pattern`, `replacement` (""), `regex` (false) | any |
//!
//! Everything is checked when the file is read: the filter parses, a regex
//! compiles within [`REGEX_SIZE_LIMIT`], header names are tokens, values hold
//! no CR, LF or NUL, `to` names its host in canonical form. A `map-local`
//! rule also needs an approval outside the project (plan 13, bn-1f9) before
//! the engine reads its file; [`Rule::text`] is what the approval digests.
//!
//! Written by `teapot rules` (bn-2us) through `Config::set_section`.
//!
//! Owner: bn-g4f.

use serde::{Deserialize, Serialize};
use teapot_core::flow::{Destination, Scheme};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};

use super::Applies::AtStart;
use super::{KeyInfo, Section, change_all};

/// Most rules in one project.
pub const MAX_RULES: usize = 256;

/// Longest rule name, in bytes.
pub const NAME_MAX: usize = 48;

/// Longest filter, pattern or header value, in bytes.
pub const TEXT_MAX: usize = 8 * 1024;

/// Longest `replace` replacement, in bytes.
pub const REPLACEMENT_MAX: usize = 64 * 1024;

/// The compiled-size limit of a `replace` regex (bytes of the compiled
/// program): a hostile `config.toml` must not make the engine build a huge
/// automaton.
pub const REGEX_SIZE_LIMIT: usize = 1024 * 1024;

/// Section `rules`: the rules in file order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Rules(pub Vec<Rule>);

impl Section for Rules {
    const NAME: &'static str = "rules";
    // `change_with`: `rules add|remove|toggle` (engine/commands/rules.rs `add`,
    // `remove`, `toggle`) save the section and then `put_in_force` the
    // compiled set. `add` takes every key but `enabled`; `toggle` flips it.
    const KEYS: &'static [KeyInfo] = &change_all(
        [
            KeyInfo::new(
                "rules[].name",
                "string",
                None,
                AtStart,
                "The rule's name, unique, 1 to 48 bytes of a-z 0-9 - _ . ; flows it touches get the tag rule:<name>; required",
            ),
            KeyInfo::new(
                "rules[].kind",
                "enum:block|map-remote|map-local|set-header|replace",
                None,
                AtStart,
                "What the rule does; required. The keys below belong to one kind each",
            ),
            KeyInfo::new(
                "rules[].filter",
                "string",
                Some("\"in:scope\""),
                AtStart,
                "Which flows the rule applies to, in the filter language",
            ),
            KeyInfo::new(
                "rules[].direction",
                "enum:request|response|both",
                Some("\"request\""),
                AtStart,
                "Which message the rule acts on",
            ),
            KeyInfo::new(
                "rules[].enabled",
                "boolean",
                Some("true"),
                AtStart,
                "Off rules are kept but never run",
            )
            .change_with("teapot rules toggle"),
            KeyInfo::new(
                "rules[].order",
                "integer",
                Some("0"),
                AtStart,
                "Lower runs first; equal orders keep their place in the file",
            ),
            KeyInfo::new(
                "rules[].to",
                "string",
                None,
                AtStart,
                "map-remote: where requests go instead, http[s]://host[:port]",
            ),
            KeyInfo::new(
                "rules[].path",
                "path",
                None,
                AtStart,
                "map-local: the file answered, relative to the project directory; needs your approval",
            ),
            KeyInfo::new(
                "rules[].status",
                "integer",
                Some("200"),
                AtStart,
                "map-local: the status of the answer",
            )
            .range(200, 599),
            KeyInfo::new(
                "rules[].content-type",
                "string",
                None,
                AtStart,
                "map-local: the Content-Type of the answer",
            ),
            KeyInfo::new(
                "rules[].header",
                "string",
                None,
                AtStart,
                "set-header: the header name",
            ),
            KeyInfo::new(
                "rules[].value",
                "string",
                None,
                AtStart,
                "set-header: its new value; absent removes the header",
            ),
            KeyInfo::new(
                "rules[].target",
                "enum:body|headers",
                Some("\"body\""),
                AtStart,
                "replace: body or header values",
            ),
            KeyInfo::new(
                "rules[].pattern",
                "string",
                None,
                AtStart,
                "replace: what to find",
            ),
            KeyInfo::new(
                "rules[].replacement",
                "string",
                Some("\"\""),
                AtStart,
                "replace: what to put instead; $1 names a group when regex is true",
            ),
            KeyInfo::new(
                "rules[].regex",
                "boolean",
                Some("false"),
                AtStart,
                "replace: pattern is a regular expression, not literal text",
            ),
        ],
        "teapot rules add",
    );

    fn check_range(&self) -> Result<(), String> {
        self.check_rules(Rule::check)
    }
}

impl Rules {
    pub(super) fn check_fields(&self) -> Result<(), String> {
        self.check_rules(Rule::check_fields)
    }

    fn check_rules(&self, check: fn(&Rule) -> Result<(), String>) -> Result<(), String> {
        if self.0.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} rules are allowed"));
        }
        let mut names = std::collections::HashSet::with_capacity(self.0.len());
        for rule in &self.0 {
            check(rule).map_err(|e| format!("rule `{}`: {e}", printable(&rule.name)))?;
            if !names.insert(rule.name.as_str()) {
                return Err(format!("rule `{}` is listed twice", rule.name));
            }
        }
        Ok(())
    }

    /// The rules in the order they run: by `order`, then by place in the file.
    #[must_use]
    pub fn in_order(&self) -> Vec<&Rule> {
        let mut rules: Vec<&Rule> = self.0.iter().collect();
        rules.sort_by_key(|r| r.order);
        rules
    }
}

/// One rule (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Rule {
    /// The rule's name: its tag on matched flows is `rule:<name>`.
    pub name: String,
    /// What it does.
    pub kind: Kind,
    /// Which flows it applies to; `None` is `in:scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Which message it acts on.
    #[serde(default, skip_serializing_if = "Direction::is_request")]
    pub direction: Direction,
    /// Off rules are kept but never run.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Lower runs first.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub order: i32,
    /// `map-remote`: where requests go instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// `map-local`: the file answered (relative paths are from the project
    /// directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `map-local`: the status of the answer (default 200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// `map-local`: the `Content-Type` of the answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// `set-header`: the header name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// `set-header`: its new value; `None` removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// `replace`: body or header values (default body).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    /// `replace`: what to find.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// `replace`: what to put instead (`$1` names a group when `regex`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    /// `replace`: `pattern` is a regex, not literal text.
    #[serde(default, skip_serializing_if = "is_false")]
    pub regex: bool,
}

/// What a rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Answer `403` locally; nothing is sent.
    Block,
    /// Send the request to another destination.
    MapRemote,
    /// Answer from a local file (approved only).
    MapLocal,
    /// Set or remove a header.
    SetHeader,
    /// Replace text in the body or the header values (buffered only).
    Replace,
}

impl Kind {
    /// The spelling in `config.toml`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::MapRemote => "map-remote",
            Self::MapLocal => "map-local",
            Self::SetHeader => "set-header",
            Self::Replace => "replace",
        }
    }

    /// True for kinds that act only on requests.
    #[must_use]
    pub const fn request_only(self) -> bool {
        matches!(self, Self::Block | Self::MapRemote | Self::MapLocal)
    }
}

/// Which message a rule acts on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// The request.
    #[default]
    Request,
    /// The response.
    Response,
    /// Both.
    Both,
}

impl Direction {
    #[allow(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's skip_serializing_if passes a reference"
    )]
    const fn is_request(&self) -> bool {
        matches!(self, Self::Request)
    }

    /// True when the rule acts on requests.
    #[must_use]
    pub const fn requests(self) -> bool {
        matches!(self, Self::Request | Self::Both)
    }

    /// True when the rule acts on responses.
    #[must_use]
    pub const fn responses(self) -> bool {
        matches!(self, Self::Response | Self::Both)
    }
}

/// What a `replace` rule searches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    /// The body (not content-decoded: an encoded body is skipped).
    #[default]
    Body,
    /// Each header value.
    Headers,
}

const fn yes() -> bool {
    true
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_true(b: &bool) -> bool {
    *b
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_false(b: &bool) -> bool {
    !*b
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(n: &i32) -> bool {
    *n == 0
}

impl Rule {
    /// A rule of `kind` named `name`, every other key at its default.
    #[must_use]
    pub fn new(name: &str, kind: Kind) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            filter: None,
            direction: Direction::Request,
            enabled: true,
            order: 0,
            to: None,
            path: None,
            status: None,
            content_type: None,
            header: None,
            value: None,
            target: None,
            pattern: None,
            replacement: None,
            regex: false,
        }
    }

    /// The rule's text as an approval digests it (bn-1f9,
    /// `approval::map_local_digest`): every key that says what the rule does,
    /// as one line of JSON in a fixed order. `enabled` and `order` are left
    /// out, so switching a rule off and on or moving it keeps its approval;
    /// changing anything else lapses it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut canonical = self.clone();
        canonical.enabled = true;
        canonical.order = 0;
        serde_json::to_string(&canonical).unwrap_or_default()
    }

    /// The tag a flow the rule matched gets.
    #[must_use]
    pub fn tag(&self) -> String {
        format!("rule:{}", self.name)
    }

    /// `map-remote`'s destination, when the rule is one and `to` reads.
    #[must_use]
    pub fn remote(&self) -> Option<Destination> {
        self.to.as_deref().and_then(|to| parse_remote(to).ok())
    }

    /// Checks the rule (module docs).
    ///
    /// # Errors
    ///
    /// What is wrong, naming the key.
    pub fn check(&self) -> Result<(), String> {
        self.check_fields()?;
        if let Some(pattern) = self.pattern.as_deref().filter(|_| self.regex) {
            compile_regex(pattern)?;
        }
        Ok(())
    }

    fn check_fields(&self) -> Result<(), String> {
        check_name(&self.name)?;
        if let Some(filter) = &self.filter {
            bounded("filter", filter, TEXT_MAX)?;
            teapot_core::filter::parse(filter).map_err(|e| format!("filter: {e}"))?;
        }
        if self.kind.request_only() && self.direction != Direction::Request {
            return Err(format!(
                "a {} rule acts on requests only; remove `direction`",
                self.kind.as_str()
            ));
        }
        self.only_own_keys()?;
        match self.kind {
            Kind::Block => Ok(()),
            Kind::MapRemote => {
                let to = self.to.as_deref().ok_or("`to` is required")?;
                parse_remote(to).map(|_| ())
            }
            Kind::MapLocal => {
                let path = self.path.as_deref().ok_or("`path` is required")?;
                if path.is_empty() || path.contains('\0') {
                    return Err("`path` must be a file path".to_owned());
                }
                bounded("path", path, 4096)?;
                if let Some(status) = self.status
                    && !(200..=599).contains(&status)
                {
                    return Err("`status` must be from 200 to 599".to_owned());
                }
                if let Some(ct) = &self.content_type {
                    field_value("content-type", ct)?;
                }
                Ok(())
            }
            Kind::SetHeader => {
                let header = self.header.as_deref().ok_or("`header` is required")?;
                header_name(header)?;
                if let Some(value) = &self.value {
                    field_value("value", value)?;
                }
                Ok(())
            }
            Kind::Replace => {
                let pattern = self.pattern.as_deref().ok_or("`pattern` is required")?;
                if pattern.is_empty() {
                    return Err("`pattern` must not be empty".to_owned());
                }
                bounded("pattern", pattern, TEXT_MAX)?;
                let replacement = self.replacement.as_deref().unwrap_or_default();
                bounded("replacement", replacement, REPLACEMENT_MAX)?;
                if self.target == Some(Target::Headers) && has_line_break(replacement) {
                    return Err(
                        "`replacement` of a headers rule must hold no CR, LF or NUL".to_owned()
                    );
                }
                Ok(())
            }
        }
    }

    /// Refuses a key that belongs to another kind.
    fn only_own_keys(&self) -> Result<(), String> {
        let keys: [(&str, bool, Kind); 9] = [
            ("to", self.to.is_some(), Kind::MapRemote),
            ("path", self.path.is_some(), Kind::MapLocal),
            ("status", self.status.is_some(), Kind::MapLocal),
            ("content-type", self.content_type.is_some(), Kind::MapLocal),
            ("header", self.header.is_some(), Kind::SetHeader),
            ("value", self.value.is_some(), Kind::SetHeader),
            ("target", self.target.is_some(), Kind::Replace),
            ("pattern", self.pattern.is_some(), Kind::Replace),
            ("replacement", self.replacement.is_some(), Kind::Replace),
        ];
        for (key, set, owner) in keys {
            if set && owner != self.kind {
                return Err(format!(
                    "`{key}` is for {} rules, not {}",
                    owner.as_str(),
                    self.kind.as_str()
                ));
            }
        }
        if self.regex && self.kind != Kind::Replace {
            return Err(format!(
                "`regex` is for replace rules, not {}",
                self.kind.as_str()
            ));
        }
        Ok(())
    }
}

/// Compiles a `replace` regex (bytes, bounded size).
///
/// # Errors
///
/// A diagnostic that identifies the error kind without copying the pattern.
pub fn compile_regex(pattern: &str) -> Result<regex::bytes::Regex, String> {
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|error| {
            let reason = match error {
                regex::Error::Syntax(_) => "invalid regex syntax".to_owned(),
                regex::Error::CompiledTooBig(limit) => {
                    format!("compiled regex exceeds the {limit}-byte size limit")
                }
                _ => "regex compilation failed".to_owned(),
            };
            format!("`pattern` is not a usable regex: {reason}")
        })
}

/// Reads `http[s]://host[:port]` (a trailing `/` is allowed; no path).
///
/// # Errors
///
/// What is wrong, with the spelling to use.
pub fn parse_remote(to: &str) -> Result<Destination, String> {
    let (scheme, rest) = if let Some(rest) = to.strip_prefix("http://") {
        (Scheme::Http, rest)
    } else if let Some(rest) = to.strip_prefix("https://") {
        (Scheme::Https, rest)
    } else {
        return Err("`to` must start with http:// or https://".to_owned());
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(
            "`to` names a scheme, a host and a port only, such as http://host:8080".to_owned(),
        );
    }
    let host = canonicalize_authority(authority.as_bytes())
        .map_err(|e| format!("`to`: the host cannot be read: {e}"))?;
    let host_text = match host {
        WireHost::Name(name) => {
            let written = host_part(authority);
            if written != name.as_str() {
                return Err(format!(
                    "`to`: write `{}` as `{}`",
                    printable(written),
                    name.as_str()
                ));
            }
            name.as_str().to_owned()
        }
        WireHost::Address(ip) => ip.to_canonical().to_string(),
        _ => return Err("`to`: the host cannot be read".to_owned()),
    };
    let after = authority
        .rfind(']')
        .map_or(authority, |close| &authority[close + 1..]);
    let port = match after.rfind(':') {
        Some(colon) => after[colon + 1..]
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("`to`: the port must be a number from 1 to 65535")?,
        None => match scheme {
            Scheme::Https => 443,
            _ => 80,
        },
    };
    Ok(Destination {
        scheme,
        host: host_text,
        port,
    })
}

/// The host of `host[:port]` or `[v6][:port]` as written.
fn host_part(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    authority.split(':').next().unwrap_or(authority)
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(format!("`name` must be 1 to {NAME_MAX} bytes"));
    }
    let ok = name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'));
    if !ok || name.starts_with('-') {
        return Err(
            "`name` may hold lower-case letters, digits and `- _ .` only, and not start with `-`"
                .to_owned(),
        );
    }
    Ok(())
}

fn bounded(key: &str, text: &str, max: usize) -> Result<(), String> {
    if text.len() > max {
        return Err(format!("`{key}` is longer than {max} bytes"));
    }
    Ok(())
}

fn has_line_break(text: &str) -> bool {
    text.contains(['\r', '\n', '\0'])
}

fn field_value(key: &str, value: &str) -> Result<(), String> {
    bounded(key, value, TEXT_MAX)?;
    if has_line_break(value) {
        return Err(format!("`{key}` must hold no CR, LF or NUL"));
    }
    Ok(())
}

/// An HTTP field name: a token (RFC 9110 5.6.2).
fn header_name(name: &str) -> Result<(), String> {
    let token = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    if name.is_empty() || name.len() > 256 || !name.bytes().all(token) {
        return Err("`header` must be a header name (letters, digits and `-`)".to_owned());
    }
    Ok(())
}

/// Text safe to quote in a message: control characters escaped, cut short.
fn printable(text: &str) -> String {
    // bn-13yf: never cut before the record: a long text that could hide a
    // credential is withheld whole.
    teapot_core::redact::cut_for_message(text, 64)
        .chars()
        .flat_map(char::escape_default)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ConfigError, SECTIONS};

    fn load(text: &str) -> Result<Config, ConfigError> {
        Config::parse_with(std::path::Path::new("config.toml"), text, SECTIONS)
    }

    fn rules(text: &str) -> Vec<Rule> {
        load(text)
            .expect("load")
            .section::<Rules>()
            .expect("rules")
            .0
    }

    #[test]
    fn reads_every_kind_and_absent_is_none() {
        assert_eq!(rules(""), Vec::<Rule>::new());
        let got = rules(
            r#"
[[rules]]
name = "debug"
kind = "set-header"
filter = "host:app.example.com"
header = "X-Debug"
value = "1"
direction = "both"

[[rules]]
name = "ads"
kind = "block"
order = -1

[[rules]]
name = "staging"
kind = "map-remote"
to = "https://staging.example.com:8443/"

[[rules]]
name = "fixture"
kind = "map-local"
path = "fixtures/a.json"
status = 201
content-type = "application/json"
enabled = false

[[rules]]
name = "flag"
kind = "replace"
direction = "response"
target = "headers"
pattern = "a(b+)"
replacement = "$1"
regex = true
"#,
        );
        assert_eq!(got.len(), 5);
        assert_eq!(got[0].direction, Direction::Both);
        assert_eq!(got[0].value.as_deref(), Some("1"));
        assert!(got[0].enabled);
        assert!(!got[3].enabled);
        assert_eq!(
            got[2].remote(),
            Some(Destination {
                scheme: Scheme::Https,
                host: "staging.example.com".to_owned(),
                port: 8443,
            })
        );
        assert_eq!(got[4].target, Some(Target::Headers));
        let section = Rules(got);
        let order: Vec<&str> = section.in_order().iter().map(|r| r.name.as_str()).collect();
        assert_eq!(order, ["ads", "debug", "staging", "fixture", "flag"]);
    }

    #[test]
    fn bad_rules_stop_the_load_and_say_why() {
        for (text, needle) in [
            ("name = \"A\"\nkind = \"block\"", "lower-case"),
            ("name = \"a\"\nkind = \"nope\"", "unknown variant"),
            ("name = \"a\"\nkind = \"block\"\nbogus = 1", "unknown field"),
            (
                "name = \"a\"\nkind = \"block\"\nfilter = \"host:\"",
                "filter",
            ),
            (
                "name = \"a\"\nkind = \"block\"\ndirection = \"response\"",
                "requests only",
            ),
            (
                "name = \"a\"\nkind = \"block\"\nto = \"http://x\"",
                "`to` is for map-remote",
            ),
            ("name = \"a\"\nkind = \"map-remote\"", "`to` is required"),
            (
                "name = \"a\"\nkind = \"map-remote\"\nto = \"ftp://x\"",
                "http:// or https://",
            ),
            (
                "name = \"a\"\nkind = \"map-remote\"\nto = \"http://Staging.example\"",
                "write `Staging.example` as `staging.example`",
            ),
            (
                "name = \"a\"\nkind = \"map-remote\"\nto = \"http://x.test/path\"",
                "a host and a port only",
            ),
            (
                "name = \"a\"\nkind = \"map-remote\"\nto = \"http://x.test:0\"",
                "port",
            ),
            ("name = \"a\"\nkind = \"map-local\"", "`path` is required"),
            (
                "name = \"a\"\nkind = \"map-local\"\npath = \"x\"\nstatus = 101",
                "200 to 599",
            ),
            (
                "name = \"a\"\nkind = \"set-header\"\nheader = \"a b\"",
                "header name",
            ),
            (
                "name = \"a\"\nkind = \"set-header\"\nheader = \"a\"\nvalue = \"x\\r\\nEvil: 1\"",
                "no CR, LF",
            ),
            (
                "name = \"a\"\nkind = \"replace\"\npattern = \"\"",
                "must not be empty",
            ),
            (
                "name = \"a\"\nkind = \"block\"\nregex = true",
                "`regex` is for replace",
            ),
        ] {
            let text = format!("[[rules]]\n{text}\n");
            let err = load(&text).expect_err(&text).to_string();
            assert!(err.contains(needle), "{text}: {err}");
        }
        let twice = "[[rules]]\nname = \"a\"\nkind = \"block\"\n[[rules]]\nname = \"a\"\nkind = \"block\"\n";
        assert!(
            load(twice)
                .expect_err("twice")
                .to_string()
                .contains("listed twice")
        );
    }

    #[test]
    fn regex_errors_hide_the_pattern_during_config_validation() {
        for (pattern, reason) in [
            ("(test-private-pattern", "invalid regex syntax"),
            ("a{100000}{100000}", "size limit"),
        ] {
            let text = format!(
                "[[rules]]\nname = \"a\"\nkind = \"replace\"\npattern = \"{pattern}\"\nregex = true\n"
            );
            let error = load(&text).expect_err("invalid regex").to_string();
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains(pattern), "{error}");
        }
    }

    #[test]
    fn written_back_with_only_the_keys_set() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        let mut config = Config::load(&path).expect("load");
        let mut rule = Rule::new("x", Kind::SetHeader);
        rule.header = Some("X-A".to_owned());
        rule.value = Some("1".to_owned());
        config.set_section(&Rules(vec![rule.clone()])).expect("set");
        config.save().expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        // The config layer orders keys itself; only the keys set are there.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            [
                "[[rules]]",
                "header = \"X-A\"",
                "kind = \"set-header\"",
                "name = \"x\"",
                "value = \"1\"",
            ],
            "{text}"
        );
        let back = Config::load(&path).expect("reload");
        assert_eq!(back.section::<Rules>().expect("rules").0, [rule]);
    }

    #[test]
    fn the_approved_text_ignores_enabled_and_order_only() {
        let mut rule = Rule::new("f", Kind::MapLocal);
        rule.path = Some("a.json".to_owned());
        let text = rule.text();
        rule.enabled = false;
        rule.order = 9;
        assert_eq!(rule.text(), text);
        rule.status = Some(404);
        assert_ne!(rule.text(), text);
        assert_eq!(rule.tag(), "rule:f");
    }
}
