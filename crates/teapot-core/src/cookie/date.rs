//! The cookie-date algorithm (RFC 6265 section 5.1.1, unchanged in 6265bis).
//!
//! Servers write `Expires` in many shapes (`Wed, 21 Oct 2015 07:28:00 GMT`,
//! `Wednesday, 21-Oct-15 07:28:00 GMT`, `Wed Oct 21 07:28:00 2015`). The RFC
//! algorithm reads all of them by token: the first token that looks like a
//! time, a day of month, a month name and a year, in that order of tests.
//! Anything it cannot read is `None`, and the caller ignores the attribute.
//! The input is an attribute value, at most 1024 bytes (`super`), so the
//! work is linear and small.

use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// RFC 6265 5.1.1 `delimiter`.
const fn is_delimiter(b: u8) -> bool {
    matches!(b, 0x09 | 0x20..=0x2F | 0x3B..=0x40 | 0x5B..=0x60 | 0x7B..=0x7E)
}

/// `min` to `max` leading digits followed by the end or a non-digit: the
/// number and the rest of the token.
fn digits(token: &[u8], min: usize, max: usize) -> Option<(u32, &[u8])> {
    let count = token.iter().take_while(|b| b.is_ascii_digit()).count();
    if count < min || count > max {
        return None;
    }
    let value = token[..count]
        .iter()
        .fold(0u32, |acc, b| acc * 10 + u32::from(b - b'0'));
    Some((value, &token[count..]))
}

/// `hms-time ( non-digit *OCTET )`.
fn time_of(token: &[u8]) -> Option<(u8, u8, u8)> {
    let (hour, rest) = digits(token, 1, 2)?;
    let rest = rest.strip_prefix(b":")?;
    let (minute, rest) = digits(rest, 1, 2)?;
    let rest = rest.strip_prefix(b":")?;
    let (second, _) = digits(rest, 1, 2)?;
    Some((
        u8::try_from(hour).ok()?,
        u8::try_from(minute).ok()?,
        u8::try_from(second).ok()?,
    ))
}

fn month_of(token: &[u8]) -> Option<Month> {
    let head = token.get(..3)?.to_ascii_lowercase();
    Some(match head.as_slice() {
        b"jan" => Month::January,
        b"feb" => Month::February,
        b"mar" => Month::March,
        b"apr" => Month::April,
        b"may" => Month::May,
        b"jun" => Month::June,
        b"jul" => Month::July,
        b"aug" => Month::August,
        b"sep" => Month::September,
        b"oct" => Month::October,
        b"nov" => Month::November,
        b"dec" => Month::December,
        _ => return None,
    })
}

/// Parses a cookie-date. `None` when the RFC algorithm fails (a missing
/// part, a value out of range, a day that does not exist in its month, a
/// year before 1601).
#[must_use]
pub fn parse(text: &[u8]) -> Option<OffsetDateTime> {
    let mut time: Option<(u8, u8, u8)> = None;
    let mut day: Option<u32> = None;
    let mut month: Option<Month> = None;
    let mut year: Option<u32> = None;
    for token in text.split(|&b| is_delimiter(b)).filter(|t| !t.is_empty()) {
        if time.is_none()
            && let Some(found) = time_of(token)
        {
            time = Some(found);
        } else if day.is_none()
            && let Some((found, _)) = digits(token, 1, 2)
        {
            day = Some(found);
        } else if month.is_none()
            && let Some(found) = month_of(token)
        {
            month = Some(found);
        } else if year.is_none()
            && let Some((found, _)) = digits(token, 2, 4)
        {
            year = Some(found);
        }
    }
    let (hour, minute, second) = time?;
    let mut year = year?;
    if (70..=99).contains(&year) {
        year += 1900;
    } else if year <= 69 {
        year += 2000;
    }
    let day = day?;
    if !(1..=31).contains(&day) || year < 1601 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let date = Date::from_calendar_date(i32::try_from(year).ok()?, month?, u8::try_from(day).ok()?)
        .ok()?;
    let time = Time::from_hms(hour, minute, second).ok()?;
    Some(PrimitiveDateTime::new(date, time).assume_utc())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::parse;

    #[test]
    fn common_shapes() {
        let want = datetime!(2015-10-21 07:28:00 UTC);
        for text in [
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "Wednesday, 21-Oct-15 07:28:00 GMT",
            "Wed Oct 21 07:28:00 2015",
            "21 october 2015 7:28:0",
            "Wed, 21-Oct-2015 07:28:00 UTC",
        ] {
            assert_eq!(parse(text.as_bytes()), Some(want), "{text}");
        }
        assert_eq!(
            parse(b"Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(datetime!(1970-01-01 0:00 UTC))
        );
        // Two-digit years: 70-99 are 19xx, 0-69 are 20xx.
        assert_eq!(
            parse(b"01 Jan 69 00:00:00"),
            Some(datetime!(2069-01-01 0:00 UTC))
        );
    }

    #[test]
    fn failures() {
        for text in [
            "",
            "garbage",
            "Wed, 21 Oct 2015 GMT",          // no time
            "Wed, 32 Oct 2015 07:28:00 GMT", // day
            "Wed, 21 Foo 2015 07:28:00 GMT", // month
            "Wed, 21 Oct 1600 07:28:00 GMT", // before 1601
            "Wed, 21 Oct 2015 24:00:00 GMT", // hour
            "Wed, 21 Oct 2015 23:60:00 GMT", // minute
            "Fri, 30 Feb 2024 00:00:00 GMT", // no such day
            "Wed, 21 Oct 20155 07:28:00 GMT",
        ] {
            assert_eq!(parse(text.as_bytes()), None, "{text}");
        }
    }
}
