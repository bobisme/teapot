//! Canonical form of a host as written on the wire (plan 9.5).
//!
//! teapot asks hallpass about a name only after turning it into one comparable
//! form. This module is that step. It is a security control: if two spellings
//! of one name came out different, or a name hid behind a spelling teapot did
//! not recognize, a request could reach a tenant who approved nothing. So every
//! doubt is an error ([`NameError`]), and an error is never "no name".
//!
//! # The rules
//!
//! A wire host is `host`, `host:port`, `[v6]` or `[v6]:port`. [`canonicalize_authority`]
//! reads that (a `CONNECT` target, a `Host` value, the authority of an
//! absolute-form target); [`canonicalize_server_name`] reads a TLS server name,
//! which has no port and no brackets. Both give a [`WireHost`]:
//!
//! * [`WireHost::Address`]: an IP literal. It carries no name. The gate asks
//!   hallpass with no name, and a destination that lists names refuses that
//!   with `name-required`. The address is the one a resolver would read (see
//!   "Odd IPv4 forms"); the connector must dial that `IpAddr`, not the text.
//! * [`WireHost::Name`]: a [`CanonicalName`], ASCII lower case, no port, no
//!   trailing dot, internationalized labels in `xn--` form.
//!
//! Steps for a name: the port is split off and discarded (digits only, at most
//! `65535`; an empty port is allowed, as in RFC 3986); the brackets of an IPv6
//! literal are stripped (no zone id); the text must be UTF-8 with no control
//! character, no white space, no `%` (percent-encoding is not decoded, because
//! a backend might decode it and see another name), no `@` (user information:
//! `good.example@evil.example` has two readings), no `/ \ ? #`, and no `*`
//! (hallpass has no wildcards); then UTS 46 `ToASCII`; then at most one trailing
//! dot is removed (a second is an error, as in hallpass); then hallpass's own
//! rules are applied to the result.
//!
//! # hallpass's rules, encoded here
//!
//! `notes/hallpass-api.md` and `hallpass/src/name.rs` (df90119): at most 253
//! characters, labels of 1 to 63 of letters, digits, `-` and `_`, no label
//! starting or ending in `-`, not an IP address, no `*`. Single labels and
//! underscores are names. What [`CanonicalName`] holds is accepted unchanged by
//! `str::parse::<HostName>()` and equals what `HostName::canonical` requires in
//! a pass file. The tests at the bottom hold a copy of hallpass's parser and
//! run it over the output, including a property test; bn-32n can replace that
//! copy with the real type once hallpass is a dependency.
//!
//! # Decision: the `idna` crate, version 1.1.0
//!
//! Chosen over `rust-url`'s `url::Host` (pulls the whole URL parser, and parses
//! IPv4 and forbidden code points by WHATWG rules that are not hallpass's) and
//! over hand-written punycode (a security control must not carry its own
//! Unicode tables). `idna` is the UTS 46 implementation `url` itself uses,
//! MIT OR Apache-2.0, its ICU data crates are `Unicode-3.0`; both are on the
//! `deny.toml` allow-list. Processing options, exactly:
//!
//! * Non-transitional processing. `idna` 1.x implements UTS 46 revision 16 and
//!   later, which has no transitional mode; `ß` stays `ß` (`xn--`), it does not
//!   become `ss`. A name that browsers resolve as `ss` is therefore a different
//!   name here, which is the safe direction (fewer matches, never a wider one).
//! * `UseSTD3ASCIIRules` as an ASCII deny list: every ASCII character except
//!   letters, digits, `-`, `.` and `_` is denied (the deny list is
//!   ``!"#$%&'()*+,/:;<=>?@[\]^`{|}~`` plus every control character and space).
//!   Plain STD3 would deny `_`, which hallpass accepts and real names use
//!   (`_dmarc`, `_sip._tcp`).
//! * `CheckHyphens` off (`Hyphens::Allow`): hallpass allows `ab--cd` and
//!   hyphens in the 3rd and 4th position; a leading or trailing hyphen is
//!   refused by the hallpass rules above. Valid `xn--` labels are still decoded
//!   and checked by `idna`.
//! * `VerifyDNSLength` off in `idna`; the lengths are checked here after the
//!   conversion, with hallpass's numbers (253 and 63) and the trailing-dot rule.
//! * `CheckBidi` and `CheckJoiners` are always on in `idna` and are left on.
//! * Full stop variants (`。`, `．`, `｡`) map to `.`, so `example。com` and
//!   `example.com` are one name, as a browser would read them.
//! * Input is at most 2048 bytes before any Unicode work, so hostile input
//!   cannot make this expensive.
//!
//! Homographs and confusables are not judged: `аpple.com` (Cyrillic а) is a
//! different, valid name, and canonicalizes to its `xn--` form. As a last
//! defence the conversion is run a second time on its own output and must not
//! change it; a name that is not a fixed point is an error, which makes
//! canonicalization idempotent by construction.
//!
//! # Odd IPv4 forms
//!
//! hallpass's parser accepts `127.1`, `2130706433` and `0x7f.1` as *names*
//! (`str::parse::<IpAddr>` rejects them, and all their labels are digits). But
//! `inet_aton`, glibc's `getaddrinfo`, and every browser's URL parser read them
//! as IPv4 addresses (`127.0.0.1`). If teapot treated them as names, a name
//! check and the resolver could read one string two ways. The rule, the same
//! as the WHATWG URL "ends in a number" rule: if the last label (after the
//! optional trailing dot) is all decimal digits, or `0x` followed by hex
//! digits, the host is read as an IPv4 address by `inet_aton` rules (one to
//! four parts, decimal, `0x` hex or leading-`0` octal, the last part filling
//! the remaining bytes) and gives [`WireHost::Address`]. If it does not parse
//! that way (`1.2.3.4.5`, `256.1.1.1`, `08`), it is [`NameError::NumericHost`],
//! not a name. So nothing that comes out as a name ends in a number, and no
//! resolver reads a [`CanonicalName`] as an address. `1.2.3.example` is a name.
//! (A pass that lists a name such as `127.1` can never match a teapot query;
//! that is harmless and `pass check` may warn.) Unbracketed IPv6 (`::1`, which
//! is not valid in `Host`) can only be read as an address, so it is
//! [`WireHost::Address`] too; an unbracketed form that is not an IPv6 literal
//! is [`NameError::Port`].

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use serde::Serialize;

/// Longest input looked at, in bytes. A name is at most 253 ASCII characters;
/// an internationalized one is a few times longer in UTF-8.
pub const MAX_INPUT_BYTES: usize = 2048;

/// Longest canonical name, as in hallpass.
const MAX_NAME: usize = 253;
/// Longest label, as in hallpass.
const MAX_LABEL: usize = 63;

/// ASCII characters denied after UTS 46 mapping: everything but letters,
/// digits, `-`, `.` and `_` (and controls and space through `true`).
const DENY: AsciiDenyList = AsciiDenyList::new(true, "!\"#$%&'()*+,/:;<=>?@[\\]^`{|}~");

/// Why a wire host could not be put in canonical form. Never "no name": a
/// caller that gets one of these refuses the request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NameError {
    /// Nothing, or only a dot or a port, where a host belongs.
    #[error("the host is empty")]
    Empty,
    /// Over [`MAX_INPUT_BYTES`].
    #[error("the host is longer than {MAX_INPUT_BYTES} bytes")]
    InputTooLong,
    /// Not valid UTF-8.
    #[error("the host is not valid UTF-8")]
    NotUtf8,
    /// A control character (NUL, tab, newline, DEL, ...) or white space.
    #[error("the host has a control character or white space (U+{0:04X})")]
    ControlOrSpace(u32),
    /// A `%`: percent-encoding is not decoded and not accepted.
    #[error("the host has percent-encoding")]
    PercentEncoding,
    /// An `@`: user information in front of the host.
    #[error("the host has user information (`@`)")]
    UserInfo,
    /// One of `/ \ ? #`: a path, query or fragment inside a host.
    #[error("the host has a path, query or fragment character")]
    PathCharacter,
    /// A `*`: hallpass has no wildcards.
    #[error("the host has a wildcard (`*`)")]
    Wildcard,
    /// Brackets that do not hold exactly an IPv6 literal.
    #[error("the brackets do not hold an IPv6 address")]
    BadBrackets,
    /// A port that is not 0 to 65535 in digits, or a colon where none belongs.
    #[error("the port is not a number from 0 to 65535, or a colon is misplaced")]
    Port,
    /// UTS 46 refused the text.
    #[error("the host is not a valid internationalized name (UTS 46)")]
    Idna,
    /// More than one trailing dot.
    #[error("the host ends in more than one dot")]
    TooManyTrailingDots,
    /// `a..b` or a leading dot.
    #[error("the host has an empty label")]
    EmptyLabel,
    /// A label over 63 characters.
    #[error("a label is longer than {MAX_LABEL} characters")]
    LabelTooLong,
    /// A name over 253 characters.
    #[error("the name is longer than {MAX_NAME} characters")]
    NameTooLong,
    /// A character other than letters, digits, `-`, `_`, or a hyphen at the
    /// start or end of a label.
    #[error(
        "a label has a character other than letters, digits, `-` and `_`, or starts or ends with `-`"
    )]
    BadLabel,
    /// The last label is a number but the host is not a valid IPv4 address:
    /// neither a name nor an address.
    #[error("the host ends in a number but is not a valid IPv4 address")]
    NumericHost,
    /// The conversion did not reach a fixed point (a defence; not seen in
    /// practice).
    #[error("the host does not have a stable canonical form")]
    Unstable,
    /// A request target that is neither origin-form, `*`, absolute-form nor an
    /// authority (raised by extraction, not by this module's functions).
    #[error("the request target has a form that cannot be read for a host")]
    TargetForm,
}

/// A host name in the one comparable form.
///
/// ASCII lower case, no port, no trailing dot, internationalized labels as
/// `xn--`. Obtainable only through
/// [`canonicalize_authority`] and [`canonicalize_server_name`], so holding one
/// means the checks ran. Accepted unchanged by hallpass's
/// `str::parse::<HostName>()`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct CanonicalName(String);

impl CanonicalName {
    /// The canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a wire host is, once canonicalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
#[non_exhaustive]
pub enum WireHost {
    /// A name, to be asked about as a name.
    Name(CanonicalName),
    /// An IP literal (any spelling a resolver reads as an address). It carries
    /// no name: the gate asks with no name. IPv4-mapped IPv6 is returned as
    /// written; the gate unmaps it.
    Address(IpAddr),
}

/// Canonicalizes an authority: `host`, `host:port`, `[v6]` or `[v6]:port`, as
/// in a `Host` value, a `CONNECT` target or the authority of an absolute-form
/// target. The port is discarded.
///
/// # Errors
///
/// A [`NameError`] for anything that is not a plain host.
pub fn canonicalize_authority(raw: &[u8]) -> Result<WireHost, NameError> {
    canonicalize(raw, true)
}

/// Canonicalizes a TLS server name (SNI): a host with no port and no brackets.
/// An IP literal is tolerated and gives [`WireHost::Address`].
///
/// # Errors
///
/// A [`NameError`] for anything that is not a plain host.
pub fn canonicalize_server_name(raw: &[u8]) -> Result<WireHost, NameError> {
    canonicalize(raw, false)
}

/// True when `raw`, the wire host that canonicalized to `name` (a `Host`
/// value, an authority or a server name, port allowed), writes `name` as it
/// is, up to ASCII letter case.
///
/// False for a trailing dot, a full-stop variant (`。`, `．`, `｡`), a Unicode
/// (U-label) spelling or anything else UTS 46 mapped. A server may route such
/// a spelling to another virtual host than the canonical name teapot judged,
/// so on a destination that lists names the gate refuses it
/// (`name-not-canonical`, bn-nto) rather than rewrite the bytes. ASCII case
/// alone is not a difference: DNS names compare case-insensitively (RFC 4343)
/// and so does every HTTP server's virtual-host match.
#[must_use]
pub fn spelled_canonically(raw: &[u8], name: &CanonicalName) -> bool {
    // A name has no `:`, so a colon starts the port.
    let host = raw
        .iter()
        .position(|&b| b == b':')
        .map_or(raw, |colon| &raw[..colon]);
    host.eq_ignore_ascii_case(name.as_str().as_bytes())
}

fn canonicalize(raw: &[u8], authority: bool) -> Result<WireHost, NameError> {
    if raw.len() > MAX_INPUT_BYTES {
        return Err(NameError::InputTooLong);
    }
    let text = std::str::from_utf8(raw).map_err(|_| NameError::NotUtf8)?;
    for c in text.chars() {
        match c {
            c if c.is_control() || c.is_whitespace() => {
                return Err(NameError::ControlOrSpace(u32::from(c)));
            }
            '%' => return Err(NameError::PercentEncoding),
            '@' => return Err(NameError::UserInfo),
            '/' | '\\' | '?' | '#' => return Err(NameError::PathCharacter),
            '*' => return Err(NameError::Wildcard),
            _ => {}
        }
    }
    let host = split_host(text, authority)?;
    match host {
        Split::Address(ip) => Ok(WireHost::Address(ip)),
        Split::Host(host) => canonicalize_host(host),
    }
}

enum Split<'a> {
    Address(IpAddr),
    Host(&'a str),
}

/// Takes the port off and the brackets away.
fn split_host(text: &str, authority: bool) -> Result<Split<'_>, NameError> {
    if let Some(rest) = text.strip_prefix('[') {
        if !authority {
            return Err(NameError::BadBrackets);
        }
        let (inner, after) = rest.split_once(']').ok_or(NameError::BadBrackets)?;
        match after.strip_prefix(':') {
            Some(port) => check_port(port)?,
            None if after.is_empty() => {}
            None => return Err(NameError::BadBrackets),
        }
        // `Ipv6Addr::from_str` refuses a zone id, an embedded `%` and any
        // other spelling that is not an address.
        let ip: Ipv6Addr = inner.parse().map_err(|_| NameError::BadBrackets)?;
        return Ok(Split::Address(IpAddr::V6(ip)));
    }
    if text.contains(']') {
        return Err(NameError::BadBrackets);
    }
    match text.matches(':').count() {
        0 => Ok(Split::Host(text)),
        1 if authority => {
            let (host, port) = text.split_once(':').ok_or(NameError::Port)?;
            check_port(port)?;
            Ok(Split::Host(host))
        }
        // Two or more colons: only an unbracketed IPv6 literal can be this.
        n if n >= 2 => text
            .parse::<Ipv6Addr>()
            .map(|ip| Split::Address(IpAddr::V6(ip)))
            .map_err(|_| NameError::Port),
        _ => Err(NameError::Port),
    }
}

/// A port is empty or one to five digits, at most 65535.
fn check_port(port: &str) -> Result<(), NameError> {
    if port.is_empty() {
        return Ok(());
    }
    if port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NameError::Port);
    }
    port.parse::<u16>().map(|_| ()).map_err(|_| NameError::Port)
}

/// The host part, no port, no brackets: UTS 46, trailing dot, number check,
/// hallpass rules.
fn canonicalize_host(host: &str) -> Result<WireHost, NameError> {
    if host.is_empty() {
        return Err(NameError::Empty);
    }
    let first = to_ascii(host)?;
    let result = finish(&first)?;
    // Fixed-point check: canonical text must canonicalize to itself.
    if let WireHost::Name(name) = &result {
        let again = finish(&to_ascii(name.as_str())?)?;
        if again != result {
            return Err(NameError::Unstable);
        }
    }
    Ok(result)
}

/// UTS 46 `ToASCII` with the options of the module docs, then ASCII lower case.
fn to_ascii(host: &str) -> Result<String, NameError> {
    #[cfg(test)]
    tests::UTS46_CALLS.with(|n| n.set(n.get() + 1));
    let ascii = Uts46::new()
        .to_ascii(host.as_bytes(), DENY, Hyphens::Allow, DnsLength::Ignore)
        .map_err(|_| NameError::Idna)?;
    Ok(ascii.to_ascii_lowercase())
}

/// Trailing dot, numeric hosts, hallpass's rules. `ascii` is IDNA output.
fn finish(ascii: &str) -> Result<WireHost, NameError> {
    let host = ascii.strip_suffix('.').unwrap_or(ascii);
    if host.ends_with('.') {
        return Err(NameError::TooManyTrailingDots);
    }
    if host.is_empty() {
        return Err(NameError::Empty);
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    if ends_in_number(last) {
        return parse_ipv4(host)
            .map(|ip| WireHost::Address(IpAddr::V4(ip)))
            .ok_or(NameError::NumericHost);
    }
    if host.len() > MAX_NAME {
        return Err(NameError::NameTooLong);
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err(NameError::EmptyLabel);
        }
        if label.len() > MAX_LABEL {
            return Err(NameError::LabelTooLong);
        }
        if label.contains('*') {
            return Err(NameError::Wildcard);
        }
        let ok = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(NameError::BadLabel);
        }
    }
    Ok(WireHost::Name(CanonicalName(host.to_owned())))
}

/// WHATWG "ends in a number": all digits, or `0x` and hex digits.
fn ends_in_number(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// One `inet_aton` number: `0x` hex, leading-`0` octal, else decimal. `None`
/// for anything else, or past `u32`.
fn inet_number(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
    let (digits, radix) = match hex {
        Some(hex) => (hex, 16),
        None if part.len() > 1 && part.starts_with('0') => (&part[1..], 8),
        None => (part, 10),
    };
    if digits.is_empty() {
        // `0x` alone: zero, as the WHATWG parser reads it.
        return (radix == 16).then_some(0);
    }
    u32::from_str_radix(digits, radix).ok()
}

/// `inet_aton`: one to four parts; all but the last are a byte, the last fills
/// the remaining bytes.
fn parse_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut value: u64 = 0;
    let (last, head) = parts.split_last()?;
    for part in head {
        let n = inet_number(part)?;
        if n > 255 {
            return None;
        }
        value = (value << 8) | u64::from(n);
    }
    let n = inet_number(last)?;
    let remaining_bits = 8 * (5 - parts.len());
    if u64::from(n) >= 1u64 << remaining_bits {
        return None;
    }
    value = (value << remaining_bits) | u64::from(n);
    Some(Ipv4Addr::from(u32::try_from(value).ok()?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    thread_local! {
        /// bn-2476: UTS 46 passes ([`to_ascii`]) on this thread, test builds
        /// only: the count of IDNA work a test can assert.
        pub static UTS46_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// The UTS 46 passes `f` made on this thread, and its result.
    pub fn uts46_calls<T>(f: impl FnOnce() -> T) -> (u64, T) {
        let before = UTS46_CALLS.with(std::cell::Cell::get);
        let out = f();
        (UTS46_CALLS.with(std::cell::Cell::get) - before, out)
    }

    /// A copy of hallpass `HostName::from_str` (df90119, `src/name.rs`), the
    /// rules `notes/hallpass-api.md` records. Returns the normalized name.
    /// bn-32n replaces this with the real type.
    fn hallpass_parse(text: &str) -> Result<String, String> {
        if text.is_empty() {
            return Err("empty".into());
        }
        if !text.is_ascii() {
            return Err("non-ASCII".into());
        }
        if text.contains('*') {
            return Err("wildcard".into());
        }
        let trimmed = text.strip_suffix('.').unwrap_or(text);
        if trimmed.parse::<IpAddr>().is_ok() {
            return Err("address".into());
        }
        if trimmed.len() > 253 {
            return Err("too long".into());
        }
        for label in trimmed.split('.') {
            let ok = (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && !label.starts_with('-')
                && !label.ends_with('-');
            if !ok {
                return Err("bad label".into());
            }
        }
        Ok(trimmed.to_ascii_lowercase())
    }

    /// `HostName::canonical`: parses and must equal the input.
    fn hallpass_canonical(text: &str) -> bool {
        hallpass_parse(text).is_ok_and(|n| n == text)
    }

    fn name(text: &str) -> String {
        match canonicalize_authority(text.as_bytes()) {
            Ok(WireHost::Name(n)) => n.as_str().to_owned(),
            other => panic!("{text:?}: expected a name, got {other:?}"),
        }
    }

    fn address(text: &str) -> IpAddr {
        match canonicalize_authority(text.as_bytes()) {
            Ok(WireHost::Address(ip)) => ip,
            other => panic!("{text:?}: expected an address, got {other:?}"),
        }
    }

    fn error(text: &str) -> NameError {
        match canonicalize_authority(text.as_bytes()) {
            Err(e) => e,
            other => panic!("{text:?}: expected an error, got {other:?}"),
        }
    }

    #[test]
    fn spellings_of_one_name_compare_equal() {
        let plain = name("bucher.example");
        for spelling in [
            "Bucher.Example",
            "BUCHER.EXAMPLE",
            "bucher.example.",
            "bucher.example:443",
            "bucher.example.:8080",
            "Bucher.Example.:80",
            "bucher.example:",
            "bucher。example",
        ] {
            assert_eq!(name(spelling), plain, "{spelling}");
        }
        let idn = name("bücher.example");
        assert_eq!(idn, "xn--bcher-kva.example");
        for spelling in [
            "BÜCHER.example",
            "bücher.example.",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.EXAMPLE:443",
            "bu\u{308}cher.example",
            "bücher．example",
        ] {
            assert_eq!(name(spelling), idn, "{spelling}");
        }
    }

    #[test]
    fn only_ascii_case_counts_as_the_canonical_spelling() {
        let canon = |text: &str| match canonicalize_authority(text.as_bytes()) {
            Ok(WireHost::Name(n)) => spelled_canonically(text.as_bytes(), &n),
            other => panic!("{text:?}: {other:?}"),
        };
        for spelling in [
            "bucher.example",
            "Bucher.Example",
            "BUCHER.EXAMPLE:443",
            "bucher.example:",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.EXAMPLE:8080",
            "_dmarc.example",
        ] {
            assert!(canon(spelling), "{spelling}");
        }
        for spelling in [
            "bucher.example.",
            "Bucher.Example.:80",
            "bucher。example",
            "bucher．example:443",
            "bücher.example",
            "BÜCHER.example",
            "bu\u{308}cher.example",
            // Fullwidth Latin letters map to ASCII under UTS 46.
            "ｂucher.example",
        ] {
            assert!(!canon(spelling), "{spelling}");
        }
        // A server name has no port; the same rule.
        let sni = |text: &str| match canonicalize_server_name(text.as_bytes()) {
            Ok(WireHost::Name(n)) => spelled_canonically(text.as_bytes(), &n),
            other => panic!("{text:?}: {other:?}"),
        };
        assert!(sni("App.Example"));
        assert!(!sni("app.example."));
    }

    proptest! {
        /// The canonical text is always its own canonical spelling.
        #[test]
        fn canonical_text_is_spelled_canonically(text in "[a-zA-Z0-9.:_-]{1,40}") {
            if let Ok(WireHost::Name(n)) = canonicalize_authority(text.as_bytes()) {
                prop_assert!(spelled_canonically(n.as_str().as_bytes(), &n));
                prop_assert!(spelled_canonically(n.as_str().to_ascii_uppercase().as_bytes(), &n));
            }
        }
    }

    #[test]
    fn non_transitional_processing_keeps_sharp_s() {
        assert_eq!(name("faß.example"), "xn--fa-hia.example");
        assert_ne!(name("faß.example"), name("fass.example"));
    }

    #[test]
    fn single_labels_and_underscores_are_names() {
        assert_eq!(name("intranet"), "intranet");
        assert_eq!(name("_dmarc.Example.NET"), "_dmarc.example.net");
        assert_eq!(name("_sip._tcp.example.net:5060"), "_sip._tcp.example.net");
        assert_eq!(name("a1.example"), "a1.example");
        assert_eq!(name("1a.example"), "1a.example");
        assert_eq!(name("ab--cd.example"), "ab--cd.example");
        assert_eq!(name("1.2.3.example"), "1.2.3.example");
        assert_eq!(name("localhost"), "localhost");
    }

    #[test]
    fn trailing_dots() {
        assert_eq!(error("a.example.."), NameError::TooManyTrailingDots);
        assert_eq!(error("a.example..:80"), NameError::TooManyTrailingDots);
        assert_eq!(error("a.example.。"), NameError::TooManyTrailingDots);
        assert_eq!(error("."), NameError::Empty);
        assert_eq!(error(".."), NameError::TooManyTrailingDots);
    }

    #[test]
    fn empty_and_malformed_labels() {
        assert_eq!(error(""), NameError::Empty);
        assert_eq!(error(":443"), NameError::Empty);
        assert_eq!(error("a..example"), NameError::EmptyLabel);
        assert_eq!(error(".example"), NameError::EmptyLabel);
        assert_eq!(error("-a.example"), NameError::BadLabel);
        assert_eq!(error("a-.example"), NameError::BadLabel);
        assert_eq!(error("a_b$.example"), NameError::Idna);
        assert_eq!(error("a,b.example"), NameError::Idna);
        assert_eq!(error("a'b.example"), NameError::Idna);
    }

    #[test]
    fn length_limits_are_hallpass_limits() {
        let label63 = "a".repeat(63);
        let label64 = "a".repeat(64);
        assert_eq!(
            name(&format!("{label63}.example")),
            format!("{label63}.example")
        );
        assert_eq!(
            error(&format!("{label64}.example")),
            NameError::LabelTooLong
        );
        // 253 characters is the most, 254 is too long.
        // Labels of 50, joined by dots, then one label to the exact length.
        let long = |n: usize| {
            let mut s = String::new();
            while n - s.len() > 60 {
                s.push_str(&"a".repeat(50));
                s.push('.');
            }
            s.push_str(&"b".repeat(n - s.len()));
            s
        };
        let ok = long(253);
        assert_eq!(ok.len(), 253);
        assert_eq!(name(&ok), ok);
        assert_eq!(name(&format!("{ok}.")), ok);
        let over = long(254);
        assert_eq!(over.len(), 254);
        assert_eq!(error(&over), NameError::NameTooLong);
        assert_eq!(
            error(&"a".repeat(MAX_INPUT_BYTES + 1)),
            NameError::InputTooLong
        );
        // The limit applies to the ASCII form: a Unicode name that grows.
        let wide = "é".repeat(60);
        assert_eq!(error(&format!("{wide}.example")), NameError::LabelTooLong);
    }

    #[test]
    fn wildcards_are_refused() {
        assert_eq!(error("*.example.com"), NameError::Wildcard);
        assert_eq!(error("a.*.example"), NameError::Wildcard);
        assert_eq!(error("*"), NameError::Wildcard);
        assert_eq!(error("a*.example"), NameError::Wildcard);
        // Full-width asterisk maps to `*` and is denied after mapping.
        assert!(canonicalize_authority("＊.example".as_bytes()).is_err());
    }

    #[test]
    fn hostile_characters_are_errors_not_names() {
        assert_eq!(error("a\0.example"), NameError::ControlOrSpace(0));
        assert_eq!(error("a.example\0"), NameError::ControlOrSpace(0));
        assert_eq!(error("a .example"), NameError::ControlOrSpace(32));
        assert_eq!(error(" a.example"), NameError::ControlOrSpace(32));
        assert_eq!(error("a.example\t"), NameError::ControlOrSpace(9));
        assert_eq!(error("a.example\r\nX: y"), NameError::ControlOrSpace(13));
        assert_eq!(error("a\u{a0}.example"), NameError::ControlOrSpace(0xa0));
        assert_eq!(
            error("a\u{3000}.example"),
            NameError::ControlOrSpace(0x3000)
        );
        assert_eq!(error("a%2eexample"), NameError::PercentEncoding);
        assert_eq!(error("%61.example"), NameError::PercentEncoding);
        assert_eq!(error("user@a.example"), NameError::UserInfo);
        assert_eq!(error("good.example@evil.example"), NameError::UserInfo);
        assert_eq!(error("a.example:80@evil.example"), NameError::UserInfo);
        assert_eq!(error("a.example/path"), NameError::PathCharacter);
        assert_eq!(error("a.example\\x"), NameError::PathCharacter);
        assert_eq!(error("a.example?x"), NameError::PathCharacter);
        assert_eq!(error("a.example#x"), NameError::PathCharacter);
        assert_eq!(error("http://a.example"), NameError::PathCharacter);
        assert!(canonicalize_authority(b"a\xff.example").is_err());
        assert_eq!(
            canonicalize_authority(b"a\xff.example"),
            Err(NameError::NotUtf8)
        );
        // Unicode that maps to forbidden ASCII is caught after mapping.
        assert!(canonicalize_authority("a\u{ff0f}b.example".as_bytes()).is_err());
        assert!(canonicalize_authority("a\u{ff20}b.example".as_bytes()).is_err());
    }

    #[test]
    fn ports() {
        assert_eq!(name("a.example:0"), "a.example");
        assert_eq!(name("a.example:65535"), "a.example");
        assert_eq!(error("a.example:65536"), NameError::Port);
        assert_eq!(error("a.example:80a"), NameError::Port);
        assert_eq!(error("a.example:-1"), NameError::Port);
        assert_eq!(error("a.example:+1"), NameError::Port);
        assert_eq!(error("a.example:000080"), NameError::Port);
        assert_eq!(error("a.example:http"), NameError::Port);
        assert_eq!(error("a.example:80:80"), NameError::Port);
        // A colon in the name part of an authority is never silently dropped.
        assert_eq!(error("a:b:c"), NameError::Port);
    }

    #[test]
    fn ip_literals_are_addresses_with_no_name() {
        let v4: IpAddr = "192.0.2.10"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(address("192.0.2.10"), v4);
        assert_eq!(address("192.0.2.10:8443"), v4);
        assert_eq!(address("192.0.2.10."), v4);
        let v6: IpAddr = "2001:db8::1"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(address("[2001:db8::1]"), v6);
        assert_eq!(address("[2001:DB8::1]:443"), v6);
        assert_eq!(address("[2001:db8::1]:"), v6);
        // Unbracketed: can only be an address, so it carries no name.
        assert_eq!(address("2001:db8::1"), v6);
        assert!(matches!(address("[::ffff:192.0.2.1]"), IpAddr::V6(_)));
        assert!(matches!(address("::1"), IpAddr::V6(_)));
    }

    #[test]
    fn bad_brackets_are_errors() {
        for bad in [
            "[2001:db8::1",
            "2001:db8::1]",
            "[]",
            "[a.example]",
            "[2001:db8::1]x",
            "[2001:db8::1]:80x",
            "[2001:db8::1]:99999",
            "[fe80::1%eth0]",
            "[fe80::1%25eth0]",
            "[v1.x]",
            "[[::1]]",
            "[::1]:80:80",
            "[1.2.3.4]",
            "a.example]",
            "2001:db8::g",
            "::1::2",
        ] {
            assert!(
                matches!(
                    canonicalize_authority(bad.as_bytes()),
                    Err(NameError::BadBrackets | NameError::Port | NameError::PercentEncoding)
                ),
                "{bad}: {:?}",
                canonicalize_authority(bad.as_bytes())
            );
        }
    }

    #[test]
    fn odd_ipv4_forms_are_addresses_as_a_resolver_reads_them() {
        let lo: IpAddr = "127.0.0.1"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        for spelling in [
            "127.1",
            "127.0.1",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "0x7f.0.0.1",
            "0X7F.0.0.1",
            "0177.0.0.1",
            "0177.1",
            "017700000001",
            "127.1.",
            "127.1:80",
        ] {
            assert_eq!(address(spelling), lo, "{spelling}");
        }
        // Full-width digits map to ASCII, then the same rule applies.
        assert_eq!(address("１２７．０．０．１"), lo);
        assert_eq!(address("0"), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(address("0x0"), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(address("4294967295"), IpAddr::V4(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn numeric_hosts_that_are_not_addresses_are_errors() {
        for bad in [
            "1.2.3.4.5",
            "256.1.1.1",
            "1.2.3.256",
            "4294967296",
            "08",
            "0128.1",
            "1.2.3.0x",
            "1.2.3.4.5.",
            "example.123",
            "a.example.0x1f",
            "999999999999999999999",
            "0xzz.1",
        ] {
            let result = canonicalize_authority(bad.as_bytes());
            // `0x` alone is zero, so `1.2.3.0x` is `1.2.3.0`.
            if bad == "1.2.3.0x" {
                assert!(
                    matches!(result, Ok(WireHost::Address(_))),
                    "{bad}: {result:?}"
                );
            } else {
                assert_eq!(result, Err(NameError::NumericHost), "{bad}");
            }
        }
        // A last label with digits and letters is a name, as for DNS.
        assert_eq!(name("example.1a"), "example.1a");
        assert_eq!(name("example.0xg"), "example.0xg");
    }

    #[test]
    fn nothing_that_is_a_name_is_read_as_an_address_by_a_resolver() {
        // For every spelling above that came out as a name, std and the
        // inet_aton rules agree it is not an address.
        for text in [
            "a.example",
            "1.2.3.example",
            "example.1a",
            "_x",
            "localhost",
        ] {
            let n = name(text);
            assert!(n.parse::<IpAddr>().is_err());
            assert!(parse_ipv4(&n).is_none());
            assert!(!ends_in_number(n.rsplit('.').next().unwrap_or("")));
        }
    }

    #[test]
    fn server_names_have_no_port_or_brackets() {
        let ok = canonicalize_server_name(b"Bucher.Example.");
        assert_eq!(ok, canonicalize_authority(b"bucher.example"));
        assert_eq!(
            canonicalize_server_name(b"a.example:443"),
            Err(NameError::Port)
        );
        assert_eq!(
            canonicalize_server_name(b"[::1]"),
            Err(NameError::BadBrackets)
        );
        assert!(matches!(
            canonicalize_server_name(b"::1"),
            Ok(WireHost::Address(_))
        ));
        assert!(matches!(
            canonicalize_server_name(b"192.0.2.1"),
            Ok(WireHost::Address(_))
        ));
        assert_eq!(canonicalize_server_name(b""), Err(NameError::Empty));
    }

    #[test]
    fn uts46_errors_are_errors() {
        // Invalid punycode, an `xn--` label that decodes to ASCII, bad bidi.
        for bad in [
            "xn--.example",
            "xn--a-.example",
            "xn--zz\u{e9}.example",
            "a\u{200d}.example",
        ] {
            assert!(canonicalize_authority(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(
            canonicalize_authority("a\u{ad}b.example".as_bytes()),
            canonicalize_authority(b"ab.example")
        );
    }

    #[test]
    fn every_name_is_accepted_by_hallpass_and_is_canonical_there() {
        for text in [
            "Bucher.Example.:443",
            "bücher.example",
            "_dmarc.example.net",
            "intranet.",
            "xn--bcher-kva.example",
            "a-b.example",
            "1.2.3.example",
        ] {
            let n = name(text);
            assert_eq!(hallpass_parse(&n), Ok(n.clone()), "{text}");
            assert!(hallpass_canonical(&n), "{text}");
        }
    }

    #[test]
    fn what_hallpass_accepts_as_a_name_but_teapot_does_not() {
        // hallpass reads these as names; teapot reads them as addresses or
        // errors, so a query never carries them.
        for text in ["127.1", "0x7f.1", "2130706433"] {
            assert!(hallpass_parse(text).is_ok());
            assert!(!matches!(
                canonicalize_authority(text.as_bytes()),
                Ok(WireHost::Name(_))
            ));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..3000)) {
            let _ = canonicalize_authority(&bytes);
            let _ = canonicalize_server_name(&bytes);
        }

        #[test]
        fn arbitrary_text_never_panics_and_names_are_hallpass_names(text in any::<String>()) {
            for result in [canonicalize_authority(text.as_bytes()), canonicalize_server_name(text.as_bytes())] {
                if let Ok(WireHost::Name(n)) = result {
                    prop_assert_eq!(hallpass_parse(n.as_str()), Ok(n.as_str().to_owned()));
                    prop_assert!(hallpass_canonical(n.as_str()));
                    prop_assert!(n.as_str().parse::<IpAddr>().is_err());
                    prop_assert!(parse_ipv4(n.as_str()).is_none());
                }
            }
        }

        #[test]
        fn canonicalization_is_idempotent(text in "[ -~\u{80}-\u{2fff}]{0,80}") {
            match canonicalize_authority(text.as_bytes()) {
                Ok(WireHost::Name(n)) => {
                    prop_assert_eq!(
                        canonicalize_authority(n.as_str().as_bytes()),
                        Ok(WireHost::Name(n.clone()))
                    );
                    prop_assert_eq!(
                        canonicalize_server_name(n.as_str().as_bytes()),
                        Ok(WireHost::Name(n))
                    );
                }
                Ok(WireHost::Address(ip)) => {
                    // An address, rendered, is an address again.
                    let again = match ip {
                        IpAddr::V4(_) => ip.to_string(),
                        IpAddr::V6(_) => format!("[{ip}]"),
                    };
                    prop_assert_eq!(canonicalize_authority(again.as_bytes()), Ok(WireHost::Address(ip)));
                }
                Err(_) => {}
            }
        }

        #[test]
        fn host_like_text_is_idempotent_and_valid(
            text in "([A-Za-z0-9_\\-]{1,12}|é|ü|ß|中|xn--[a-z0-9]{1,6})(\\.([A-Za-z0-9_\\-]{1,12}|é|ü|中|xn--[a-z0-9]{1,6})){0,4}\\.?(:[0-9]{1,5})?"
        ) {
            if let Ok(WireHost::Name(n)) = canonicalize_authority(text.as_bytes()) {
                prop_assert_eq!(
                    canonicalize_authority(n.as_str().as_bytes()),
                    Ok(WireHost::Name(n.clone()))
                );
                prop_assert!(hallpass_canonical(n.as_str()));
            }
        }

        #[test]
        fn case_port_and_dot_do_not_change_the_name(
            labels in proptest::collection::vec("[a-z0-9_]{1,10}", 1..5),
            port in proptest::option::of(0u16..=65535),
            dot in any::<bool>(),
            upper in any::<bool>(),
        ) {
            let mut base = labels.join(".");
            // A numeric last label is an address, not a name.
            base.push_str(".x");
            let plain = canonicalize_authority(base.as_bytes());
            prop_assert!(matches!(plain, Ok(WireHost::Name(_))));
            let mut spelled = if upper { base.to_ascii_uppercase() } else { base.clone() };
            if dot { spelled.push('.'); }
            if let Some(p) = port { { use std::fmt::Write as _; let _ = write!(spelled, ":{p}"); } }
            prop_assert_eq!(canonicalize_authority(spelled.as_bytes()), plain);
        }
    }
}
