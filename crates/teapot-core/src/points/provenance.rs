//! Where a point is, in the request's own bytes (bn-1899).
//!
//! A [`super::PointId`] is made from decoded, lossy and cut names: `%FF`
//! and `%FE` both read as U+FFFD, two cookie or XML names that share their
//! first [`MAX_NAME`] bytes read the same, and a path point is only its
//! segment number. So two requests can each have a point of one id that
//! are different fields. [`provenance`] says where a point is without that
//! loss, so a caller that carries a point from one request to another (a
//! macro step built again, `crate::scan::fresh` in the engine) can prove
//! the two are the same field:
//!
//! | Location | Provenance |
//! |---|---|
//! | query, form | the raw name bytes as sent (before percent-decoding, whole), and which pair of that raw name it is |
//! | cookie | the raw name bytes (whole, no lossy UTF-8) and which pair of that raw name it is |
//! | multipart | the name and occurrence: a part header is printable ASCII and a name over the limit lists no point, so the name is exact |
//! | header | the name and occurrence: configured names are ASCII |
//! | JSON | the path: JSON text is UTF-8 and keys are read exactly |
//! | XML | the path as structured steps ([`XmlStep`]): each raw name whole, its position among siblings of that raw name, and whether it is an attribute (`xml::Leaf::raw`), so a literal tag `a[2]` is never the second `a` |
//! | path | the segment number and the segment's place among the raw segments of the whole path; the other segments are the caller's (the route, [`route`]) |
//! | nested | the outer point's provenance, the encoding, and the inner step, when no inner name was read lossily or may have been cut, and an inner XML path has no index or attribute (its joined text cannot tell `a[2]` the second `a` from a tag named `a[2]`) |
//!
//! Nothing here reads a capped copy: [`route`] splits the whole path, a
//! query or form name is read from the whole part, a cookie name whole.
//! A limit of the extraction (the path's 32 segments and 8 KiB, the query
//! and body caps) only decides which points exist; a provenance is of the
//! whole request.
//!
//! A value is never part of a provenance: it is what a caller writes.
//!
//! Owner: bn-1899.

use super::{Address, Location, Parts, Point, PointId, Step, xml};
use crate::shape::{Input, MAX_NAME, Part};
use crate::sniff::pretty::percent_decode;

/// Where a point is (module doc). Holds names, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// A named value: its raw name and which value of that raw name it is.
    Name {
        /// Query, form, multipart, cookie or header.
        location: Location,
        /// The name's bytes as sent.
        raw: Vec<u8>,
        /// From 0, among the values of this location with the same raw name.
        occurrence: usize,
    },
    /// A JSON leaf.
    Json {
        /// Its rooted path.
        path: String,
    },
    /// An XML leaf.
    Xml {
        /// The raw path (`xml::Leaf::raw`).
        raw: Vec<XmlStep>,
    },
    /// A path segment.
    Segment {
        /// From 1, in the extraction's normalised path.
        number: usize,
        /// Its place among the raw segments of the whole path ([`route`]).
        index: usize,
    },
    /// A value inside another point's decoded value.
    Nested {
        /// The outer point's provenance.
        outer: Box<Self>,
        /// How the outer value is decoded.
        encoding: String,
        /// Where the point is in the decoded value.
        inner: Step,
    },
}

/// One step of an XML leaf's raw path (bn-1899, review th-wi0ym0):
/// structured, so no name can read as an index or an attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlStep {
    /// The raw name bytes, whole.
    pub name: Vec<u8>,
    /// From 1, among the siblings of the same raw name (1 for an
    /// attribute).
    pub index: usize,
    /// An attribute, not an element.
    pub attribute: bool,
}

/// One segment of a path as sent: its raw bytes and where it starts in the
/// path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSegment {
    /// The bytes between two `/` (or the path's end), as sent.
    pub bytes: Vec<u8>,
    /// Where they start in the path.
    pub start: usize,
}

/// Why [`provenance`] cannot say where a point is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unproven {
    /// The point is not one of this request's (its raw name is not found
    /// where the point says, or a nested point's outer point is missing).
    NotFound,
    /// A nested point's inner name was read lossily (U+FFFD) or may have
    /// been cut: two different names could read the same.
    Lossy,
}

impl Unproven {
    /// In words.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "its raw name was not found in the request",
            Self::Lossy => "a name inside its decoded value was read lossily or cut",
        }
    }
}

/// The provenance of `point`, one of `points` (the extraction of `parts`,
/// nested points' outer points included).
///
/// # Errors
///
/// [`Unproven`]: the point cannot be placed in `parts` without loss.
pub fn provenance(
    parts: &Parts<'_>,
    points: &[Point],
    point: &Point,
) -> Result<Provenance, Unproven> {
    provenance_at(parts, points, point.location, &point.address, point, 0)
}

/// Most outer links followed (a nested chain is far shorter).
const MAX_CHAIN: usize = 16;

fn provenance_at(
    parts: &Parts<'_>,
    points: &[Point],
    location: Location,
    address: &Address,
    point: &Point,
    depth: usize,
) -> Result<Provenance, Unproven> {
    let input = input_of(parts);
    match address {
        Address::Nested {
            outer,
            encoding,
            inner,
        } => {
            if depth >= MAX_CHAIN {
                return Err(Unproven::NotFound);
            }
            if !lossless(&inner.address) {
                return Err(Unproven::Lossy);
            }
            let id = PointId::of(outer.location, &outer.address);
            let holder = points
                .iter()
                .find(|p| p.id == id)
                .ok_or(Unproven::NotFound)?;
            let outer = provenance_at(
                parts,
                points,
                outer.location,
                &outer.address,
                holder,
                depth + 1,
            )?;
            Ok(Provenance::Nested {
                outer: Box::new(outer),
                encoding: encoding.clone(),
                inner: (**inner).clone(),
            })
        }
        Address::Json { path } => Ok(Provenance::Json {
            path: path.rooted().to_string(),
        }),
        Address::Segment { number } => {
            let span = point.span.ok_or(Unproven::NotFound)?;
            let index = route(parts)
                .iter()
                .position(|s| s.start == span.start)
                .ok_or(Unproven::NotFound)?;
            Ok(Provenance::Segment {
                number: *number,
                index,
            })
        }
        Address::Xml { path } => {
            let leaf = xml::read(input.body, super::MAX_POINTS)
                .leaves
                .into_iter()
                .find(|l| {
                    l.path == *path
                        && l.span.map(|(start, end)| super::ValueRange {
                            part: Part::Body,
                            start,
                            end,
                        }) == point.span
                })
                .ok_or(Unproven::NotFound)?;
            Ok(Provenance::Xml { raw: leaf.raw })
        }
        Address::Name { name, occurrence } => match location {
            Location::Query | Location::Form => {
                let part = if location == Location::Query {
                    input.query.unwrap_or_default()
                } else {
                    input.body
                };
                let span = point.span.ok_or(Unproven::NotFound)?;
                pair_name(part, span.start)
                    .filter(|(raw, _)| decodes_to(raw, name))
                    .map(|(raw, occurrence)| Provenance::Name {
                        location,
                        raw,
                        occurrence,
                    })
                    .ok_or(Unproven::NotFound)
            }
            Location::Cookie => cookie_name(parts, name, *occurrence)
                .map(|(raw, occurrence)| Provenance::Name {
                    location,
                    raw,
                    occurrence,
                })
                .ok_or(Unproven::NotFound),
            _ => Ok(Provenance::Name {
                location,
                raw: name.as_bytes().to_vec(),
                occurrence: *occurrence,
            }),
        },
    }
}

/// The request as the extraction reads it.
fn input_of<'a>(parts: &Parts<'a>) -> Input<'a> {
    Input::new(parts.method, "http", "", 0, parts.target)
        .with_headers(parts.headers)
        .with_body(parts.body)
}

/// The raw name of the `&`-separated pair whose value starts at `value_at`
/// in `part`, and which pair of that raw name it is. The value starts
/// after the pair's first `=`, or at its end when it has none.
fn pair_name(part: &[u8], value_at: usize) -> Option<(Vec<u8>, usize)> {
    let before = part.get(..value_at)?;
    let start = before
        .iter()
        .rposition(|&b| b == b'&')
        .map_or(0, |amp| amp + 1);
    let mut raw = &part[start..value_at];
    if raw.last() == Some(&b'=') {
        raw = &raw[..raw.len() - 1];
    } else if part.get(value_at).is_some_and(|&b| b != b'&') {
        // No `=` before the value: the value would have to start at the
        // pair's end.
        return None;
    }
    let occurrence = part[..start]
        .split(|&b| b == b'&')
        .filter(|pair| {
            let name = pair
                .iter()
                .position(|&b| b == b'=')
                .map_or(&pair[..], |eq| &pair[..eq]);
            !pair.is_empty() && name == raw
        })
        .count();
    Some((raw.to_vec(), occurrence))
}

/// Whether raw pair name bytes read as `name` (the inventory's reading,
/// cut to its limit).
fn decodes_to(raw: &[u8], name: &str) -> bool {
    let head = raw.get(..4 * MAX_NAME).unwrap_or(raw);
    let mut decoded = percent_decode(&String::from_utf8_lossy(head));
    if decoded.len() > MAX_NAME {
        let mut end = MAX_NAME;
        while !decoded.is_char_boundary(end) {
            end -= 1;
        }
        decoded.truncate(end);
    }
    decoded == name
}

/// The raw name of the cookie pair the extraction names `name` and
/// `occurrence` (`extract::cookies`' reading), and which pair of that raw
/// name it is.
fn cookie_name(parts: &Parts<'_>, name: &str, occurrence: usize) -> Option<(Vec<u8>, usize)> {
    let mut seen = 0;
    let mut raws: Vec<&[u8]> = Vec::new();
    for field in parts.headers.get_all(b"cookie") {
        for pair in field.split(|&b| b == b';') {
            let pair = pair.trim_ascii();
            let raw = pair
                .iter()
                .position(|&b| b == b'=')
                .map_or(pair, |eq| &pair[..eq])
                .trim_ascii();
            if raw.is_empty() {
                continue;
            }
            let read = String::from_utf8_lossy(raw.get(..MAX_NAME).unwrap_or(raw));
            if read == name {
                if seen == occurrence {
                    let same = raws.iter().filter(|r| **r == raw).count();
                    return Some((raw.to_vec(), same));
                }
                seen += 1;
            }
            raws.push(raw);
        }
    }
    None
}

/// Whether every name in `address` was read without loss: no U+FFFD, and
/// none as long as the name limit (it may have been cut there).
fn lossless(address: &Address) -> bool {
    let ok = |name: &str| !name.contains('\u{FFFD}') && name.len() < MAX_NAME;
    match address {
        Address::Name { name, .. } => ok(name),
        // A nested XML path is only its joined text: `a[2]` may be the
        // second `a` or a tag named `a[2]`, `@id` an attribute or an
        // element named so (review th-wi0ym0). With no raw path to tell
        // them apart, a piece with an index or an attribute is refused.
        Address::Xml { path } => path
            .split('/')
            .skip(1)
            .all(|piece| !piece.contains(['[', ']', '@']) && ok(piece)),
        // JSON keys are never cut; a lossy reading still merges keys.
        Address::Json { path } => !path.rooted().to_string().contains('\u{FFFD}'),
        Address::Segment { .. } => true,
        Address::Nested { outer, inner, .. } => {
            lossless(&outer.address) && lossless(&inner.address)
        }
    }
}

/// Every segment of the whole path of `parts`, as sent.
///
/// bn-1899 (review th-3p9coo): no cap and no normalisation: the bytes
/// between `/`s, empty, `.` and `..` segments kept. Two requests have the same route
/// only if their whole paths split the same; a caller compares every
/// segment no macro value is bound to byte for byte, and a bound one only
/// when it is [`safe_bound`].
#[must_use]
pub fn route(parts: &Parts<'_>) -> Vec<RawSegment> {
    let path = input_of(parts).path;
    let rest = path.strip_prefix(b"/").unwrap_or(path);
    let base = path.len() - rest.len();
    let mut start = base;
    rest.split(|&b| b == b'/')
        .map(|bytes| {
            let at = start;
            start += bytes.len() + 1;
            RawSegment {
                bytes: bytes.to_vec(),
                start: at,
            }
        })
        .collect()
}

/// Whether a path segment a macro value fills keeps the route a server
/// reads.
///
/// bn-1899 (review th-3p9coo): not empty; once percent-decoded, no
/// `/` or `\` (a separator some servers split on), no `%` left (a double
/// encoding), and before any `;` not `.` or `..` (a dot segment, `..;`
/// included, that moves the rest of the path).
#[must_use]
pub fn safe_bound(segment: &[u8]) -> bool {
    if segment.is_empty() {
        return false;
    }
    let decoded = super::extract::path_decode(segment);
    let head = decoded.split(|&b| b == b';').next().unwrap_or_default();
    !decoded.iter().any(|&b| matches!(b, b'/' | b'\\' | b'%')) && head != b"." && head != b".."
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{Options, extract};

    fn named(raw: &[u8], occurrence: usize) -> Provenance {
        Provenance::Name {
            location: Location::Query,
            raw: raw.to_vec(),
            occurrence,
        }
    }

    #[test]
    fn a_pair_name_is_the_raw_bytes_before_its_value() {
        let q = b"a=1&%61=2&b&a=3";
        assert_eq!(pair_name(q, 2), Some((b"a".to_vec(), 0)));
        assert_eq!(pair_name(q, 8), Some((b"%61".to_vec(), 0)));
        // `b` has no `=`: its value starts (empty) at the pair's end.
        assert_eq!(pair_name(q, 11), Some((b"b".to_vec(), 0)));
        assert_eq!(pair_name(q, 14), Some((b"a".to_vec(), 1)));
        // Not where a value starts.
        assert_eq!(pair_name(q, 1), None);
    }

    #[test]
    fn query_points_carry_their_raw_name_and_its_occurrence() {
        let headers = crate::flow::Headers::default();
        let parts = Parts {
            method: b"GET",
            target: b"/s?a=1&%61=2&a=3",
            headers: &headers,
            body: b"",
        };
        let found = extract(&parts, &Options::default()).points;
        let got: Vec<Provenance> = found
            .iter()
            .filter(|p| p.location == Location::Query)
            .map(|p| provenance(&parts, &found, p).expect("proved"))
            .collect();
        assert_eq!(got, [named(b"a", 0), named(b"%61", 0), named(b"a", 1)]);
    }

    fn bytes(route: &[RawSegment]) -> Vec<&[u8]> {
        route.iter().map(|s| &s.bytes[..]).collect()
    }

    /// Review th-3p9coo: the route is every raw segment, dot segments
    /// kept, and a path point is placed in it.
    #[test]
    fn a_path_point_is_its_number_and_its_place_in_the_raw_path() {
        let headers = crate::flow::Headers::default();
        let parts = Parts {
            method: b"GET",
            target: b"/a/./b/../c/7?q=1",
            headers: &headers,
            body: b"",
        };
        assert_eq!(
            bytes(&route(&parts)),
            [&b"a"[..], b".", b"b", b"..", b"c", b"7"]
        );
        let found = extract(&parts, &Options::default()).points;
        let last = found
            .iter()
            .find(|p| p.id.as_str() == "p1:path:3")
            .expect("3");
        assert_eq!(
            provenance(&parts, &found, last),
            Ok(Provenance::Segment {
                number: 3,
                index: 5
            })
        );
    }

    /// Review th-3p9coo: no segment or byte cap. The extraction keeps 32
    /// segments and 8 KiB; the route keeps all of them.
    #[test]
    fn the_route_is_the_whole_path_past_every_extraction_cap() {
        let headers = crate::flow::Headers::default();
        let many = format!("{}/..{}/private", "/a".repeat(33), "/b".repeat(5));
        let parts = Parts {
            method: b"GET",
            target: many.as_bytes(),
            headers: &headers,
            body: b"",
        };
        let got = route(&parts);
        assert_eq!(got.len(), 33 + 1 + 5 + 1);
        assert_eq!(got[33].bytes, b"..");
        assert_eq!(got[39].bytes, b"private");
        let long = format!("/{}/tail", "a".repeat(9000));
        let parts = Parts {
            target: long.as_bytes(),
            ..parts
        };
        let got = route(&parts);
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].bytes, b"tail");
        assert_eq!(got[1].start, 9002);
    }

    /// A bound segment that would move the rest of the path is not safe.
    #[test]
    fn a_bound_segment_that_moves_the_path_is_not_safe() {
        for bad in [
            &b""[..],
            b".",
            b"..",
            b"%2e%2E",
            b".%2e",
            b"..;x=1",
            b"a%2Fb",
            b"a%5cb",
            b"a\\b",
            b"%252e",
        ] {
            assert!(!safe_bound(bad), "{}", String::from_utf8_lossy(bad));
        }
        for good in [&b"t-1"[..], b"a.b", b"...", b"x;v=1", b"%41"] {
            assert!(safe_bound(good), "{}", String::from_utf8_lossy(good));
        }
    }

    /// Review th-wi0ym0: a tag named `a[2]` is not the second `a`, and an
    /// element named `@id` is not an attribute.
    #[test]
    fn an_xml_raw_path_is_structured() {
        let mut headers = crate::flow::Headers::default();
        headers.push("Content-Type", "application/xml");
        let read = |body: &'static [u8]| {
            let parts = Parts {
                method: b"POST",
                target: b"/x",
                headers: &headers,
                body,
            };
            let found = extract(&parts, &Options::default()).points;
            found
                .iter()
                .filter(|p| p.location == Location::Xml)
                .map(|p| (p.id.as_str().to_owned(), provenance(&parts, &found, p)))
                .collect::<Vec<_>>()
        };
        let literal = read(b"<r><a[2]>1</a[2]></r>");
        let second = read(b"<r><a>0</a><a>1</a></r>");
        let id = "p1:xml:/r/a[2]";
        let pick = |got: &[(String, Result<Provenance, Unproven>)]| {
            got.iter()
                .find(|(i, _)| i == id)
                .map(|(_, p)| p.clone())
                .expect(id)
        };
        assert_ne!(pick(&literal), pick(&second));
    }

    #[test]
    fn an_inner_name_read_lossily_is_not_proved() {
        assert!(lossless(&Address::Name {
            name: "a".to_owned(),
            occurrence: 0
        }));
        assert!(!lossless(&Address::Name {
            name: "a\u{FFFD}".to_owned(),
            occurrence: 0
        }));
        assert!(!lossless(&Address::Xml {
            path: format!("/r/{}[2]/@x", "e".repeat(MAX_NAME)),
        }));
        // Review th-wi0ym0: a joined path cannot tell `e[2]` the second
        // `e` from a tag named so, or `@x` an attribute from an element.
        assert!(!lossless(&Address::Xml {
            path: "/r/e[2]".to_owned(),
        }));
        assert!(!lossless(&Address::Xml {
            path: "/r/e/@x".to_owned(),
        }));
        assert!(lossless(&Address::Xml {
            path: "/r/e/x".to_owned(),
        }));
    }
}
