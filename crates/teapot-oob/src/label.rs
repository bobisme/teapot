//! Labels (notes/oob-layout.md, section 2).
//!
//! A label is 128 random bits written as 26 lowercase base32 characters
//! (RFC 4648 alphabet, no padding). 128 bits take 25.6 characters, so the
//! last character carries 3 bits and two zero bits: a spelling whose last
//! character has either set is not a label. A label is safe in a URL path
//! segment and in a DNS label, and it is read case-insensitively.

use std::fmt;

/// The characters of a label.
pub const LEN: usize = 26;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// One label: 128 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Label(u128);

impl Label {
    /// A fresh label from the operating system's random source; `None` when
    /// it gave none.
    #[must_use]
    pub fn random() -> Option<Self> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).ok()?;
        Some(Self(u128::from_be_bytes(bytes)))
    }

    /// The label a spelling names, read case-insensitively; `None` for
    /// anything that is not exactly a label.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() != LEN {
            return None;
        }
        // 26 characters of 5 bits: 130 bits, the low two of which are zero.
        let mut value: u128 = 0;
        let mut spare = 0_u8;
        for (i, &c) in text.iter().enumerate() {
            let digit = match c.to_ascii_lowercase() {
                c @ b'a'..=b'z' => c - b'a',
                c @ b'2'..=b'7' => c - b'2' + 26,
                _ => return None,
            };
            if i + 1 == LEN {
                if digit & 0b11 != 0 {
                    return None;
                }
                spare = digit >> 2;
            } else {
                value = (value << 5) | u128::from(digit);
            }
        }
        // 25 characters gave 125 bits; the last gives the low 3.
        Some(Self((value << 3) | u128::from(spare)))
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = [0_u8; LEN];
        // The value shifted left by 2: 130 bits in 26 groups of 5. Group `i`
        // is the value's bits from `123 - 5i` up; the last is its low 3 bits.
        for (i, slot) in out.iter_mut().enumerate() {
            let shift = 123 - 5 * i32::try_from(i).unwrap_or(0);
            let group = if shift >= 0 {
                (self.0 >> shift) & 0x1f
            } else {
                (self.0 << 2) & 0x1f
            };
            *slot = ALPHABET[usize::try_from(group).unwrap_or(0)];
        }
        f.write_str(std::str::from_utf8(&out).unwrap_or_default())
    }
}

/// The label a request target carries in its first path segment: origin
/// form (`/LABEL/...`) or absolute form (`http://host/LABEL/...`).
#[must_use]
pub fn in_target(target: &[u8]) -> Option<Label> {
    let path = if target.first() == Some(&b'/') {
        target
    } else {
        // `scheme://authority/path`: the path starts at the first `/` after
        // the `//`.
        let after = target
            .windows(3)
            .position(|w| w == b"://")
            .map(|at| &target[at + 3..])?;
        let slash = after.iter().position(|&b| b == b'/')?;
        &after[slash..]
    };
    let segment = &path[1..];
    let end = segment
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(segment.len());
    Label::parse(&segment[..end])
}

/// What a `Host` says about the label (bn-bze7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InHost {
    /// The host is not `domain` or a name under it (or there is no `Host`).
    Outside,
    /// The domain itself, or a name under it whose leftmost label is not a
    /// label's spelling.
    NoLabel,
    /// A name under the domain whose leftmost label is a label's spelling
    /// (minted or not), read case-insensitively.
    Label(Label),
}

/// The label a `Host` value carries as its leftmost label under `domain`:
/// `<label>.<domain>`, any case, with an optional port and trailing dot.
/// An IP literal is [`InHost::Outside`].
#[must_use]
pub fn in_host(host: &[u8], domain: &crate::dns::Name) -> InHost {
    let host = host.trim_ascii();
    if host.first() == Some(&b'[') {
        return InHost::Outside;
    }
    let host = match host.iter().rposition(|&b| b == b':') {
        Some(at) if host[at + 1..].iter().all(u8::is_ascii_digit) => &host[..at],
        Some(_) => return InHost::Outside,
        None => host,
    };
    let host = host.strip_suffix(b".").unwrap_or(host);
    let labels: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
    let zone = domain.labels();
    let Some(n) = labels.len().checked_sub(zone.len()) else {
        return InHost::Outside;
    };
    let under = labels[n..]
        .iter()
        .zip(zone)
        .all(|(a, b)| a.eq_ignore_ascii_case(b));
    if !under {
        return InHost::Outside;
    }
    match labels.first() {
        Some(first) if n > 0 => Label::parse(first).map_or(InHost::NoLabel, InHost::Label),
        _ => InHost::NoLabel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_leftmost_host_label_under_the_domain_is_the_label() {
        let domain = crate::dns::Name::host("oob.example.net").expect("domain");
        let label = Label::random().expect("random");
        let text = label.to_string();
        let up = text.to_ascii_uppercase();
        for host in [
            format!("{text}.oob.example.net"),
            format!("{up}.OOB.Example.NET"),
            format!("{text}.oob.example.net:8080"),
            format!("{text}.oob.example.net."),
            format!("{text}.deeper.oob.example.net"),
            format!(" {text}.oob.example.net "),
        ] {
            assert_eq!(
                in_host(host.as_bytes(), &domain),
                InHost::Label(label),
                "{host}"
            );
        }
        for host in [
            "oob.example.net".to_owned(),
            "www.oob.example.net".to_owned(),
            format!("x.{text}.oob.example.net"),
        ] {
            assert_eq!(in_host(host.as_bytes(), &domain), InHost::NoLabel, "{host}");
        }
        for host in [
            format!("{text}.example.net"),
            format!("{text}.xoob.example.net"),
            format!("{text}.oob.example.net.evil.test"),
            "[::1]:80".to_owned(),
            "127.0.0.1".to_owned(),
            format!("{text}.oob.example.net:http"),
            String::new(),
        ] {
            assert_eq!(in_host(host.as_bytes(), &domain), InHost::Outside, "{host}");
        }
    }

    #[test]
    fn a_label_round_trips_and_reads_in_any_case() {
        for value in [0, 1, u128::MAX, 0x0123_4567_89ab_cdef_0011_2233_4455_6677] {
            let label = Label(value);
            let text = label.to_string();
            assert_eq!(text.len(), LEN);
            assert!(
                text.bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            );
            assert_eq!(Label::parse(text.as_bytes()), Some(label), "{text}");
            assert_eq!(
                Label::parse(text.to_ascii_uppercase().as_bytes()),
                Some(label)
            );
        }
        assert_eq!(Label(0).to_string(), "a".repeat(LEN));
        assert_eq!(Label(u128::MAX).to_string(), format!("{}4", "7".repeat(25)));
    }

    #[test]
    fn a_non_label_is_refused() {
        let good = Label(42).to_string();
        for bad in [
            String::new(),
            good[1..].to_owned(),
            format!("{good}a"),
            format!("{}1", &good[..25]),
            format!("{}=", &good[..25]),
            // Spare bits set in the last character.
            format!("{}b", &good[..25]),
        ] {
            assert_eq!(Label::parse(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn the_first_path_segment_is_the_label() {
        let label = Label::random().expect("random");
        let text = label.to_string();
        for target in [
            format!("/{text}"),
            format!("/{text}/"),
            format!("/{text}/more/path"),
            format!("/{text}?q=1"),
            format!("/{text}#f"),
            format!("/{}/x", text.to_ascii_uppercase()),
            format!("http://oob.example/{text}/x"),
            format!("https://u@oob.example:8080/{text}"),
        ] {
            assert_eq!(in_target(target.as_bytes()), Some(label), "{target}");
        }
        for target in [
            "/".to_owned(),
            "*".to_owned(),
            format!("/x/{text}"),
            format!("/{text}x"),
            text.clone(),
            format!("http://{text}/"),
            "oob.example:443".to_owned(),
        ] {
            assert_eq!(in_target(target.as_bytes()), None, "{target}");
        }
    }
}
