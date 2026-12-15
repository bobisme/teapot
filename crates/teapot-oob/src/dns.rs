//! The DNS wire format, as far as the interaction server needs it
//! (bn-bze7, notes/oob-layout.md section 8).
//!
//! No crate in the tree parses a DNS query on the server side or looks up
//! NS records (asupersync's resolver does A, AAAA, MX, SRV and TXT only), so
//! this module does both, and nothing more:
//!
//! - [`parse_query`] reads one query: the header and exactly one question.
//!   It never panics and never loops: every read is bounds-checked, a
//!   compression pointer must point strictly backwards (so a chain of them
//!   ends), at most [`MAX_JUMPS`] are followed, and a name is at most
//!   [`MAX_NAME`] octets. A query longer than [`MAX_QUERY`] is not read.
//! - [`Zone::answer`] builds the answer of the authoritative-only server:
//!   the header, the question copied as received, and at most
//!   [`ANSWER_EXTRA`] bytes of records. [`Zone::new`] refuses a
//!   configuration whose largest answer would be longer. That bounds the
//!   answers; it is not the amplification guard.
//! - [`udp_reply`] is the amplification guard: every UDP reply goes through
//!   it as it is sent, whatever its kind. A reply is at most twice the
//!   length of the query that caused it, and at most 512 bytes; a longer
//!   one goes out truncated (`TC`, the question alone, never longer than
//!   the query), and the resolver asks again over TCP, which gets the whole
//!   answer.
//! - [`build_query`] and [`parse_response`] are the client side of the
//!   delegation check ([`crate::delegation`]).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bytes of a DNS header.
pub const HEADER: usize = 12;

/// The longest query read. A query without EDNS fits 512 bytes, and one
/// with an OPT record still does: nothing longer is a query for us.
pub const MAX_QUERY: usize = 512;

/// The longest UDP answer (RFC 1035 without EDNS; this server does not
/// implement EDNS).
pub const MAX_UDP_ANSWER: usize = 512;

/// Most bytes of records in one answer, beside the header and the question:
/// a bound on the configuration ([`Zone::new`]), not the amplification
/// guard ([`udp_reply`]).
pub const ANSWER_EXTRA: usize = 256;

/// A UDP reply is at most this many times its query's length
/// ([`udp_reply`]).
pub const UDP_RATIO: usize = 2;

/// Most octets of a name on the wire.
pub const MAX_NAME: usize = 255;

/// Most octets of one label.
pub const MAX_LABEL: usize = 63;

/// Most compression pointers followed in one name.
pub const MAX_JUMPS: usize = 16;

/// TTL of the A and AAAA answers: 0, so every lookup of a label reaches the
/// server.
pub const LABEL_TTL: u32 = 0;

/// TTL of the apex SOA and NS answers.
pub const APEX_TTL: u32 = 300;

/// Record types the server answers or names.
pub mod rtype {
    /// IPv4 address.
    pub const A: u16 = 1;
    /// Name server.
    pub const NS: u16 = 2;
    /// Canonical name.
    pub const CNAME: u16 = 5;
    /// Start of authority.
    pub const SOA: u16 = 6;
    /// Mail exchange.
    pub const MX: u16 = 15;
    /// Text.
    pub const TXT: u16 = 16;
    /// IPv6 address.
    pub const AAAA: u16 = 28;
    /// Any.
    pub const ANY: u16 = 255;
}

/// The Internet class.
pub const CLASS_IN: u16 = 1;

/// Response codes.
pub mod rcode {
    /// No error.
    pub const NOERROR: u8 = 0;
    /// The query could not be read.
    pub const FORMERR: u8 = 1;
    /// The name does not exist.
    pub const NXDOMAIN: u8 = 3;
    /// The operation is not implemented.
    pub const NOTIMP: u8 = 4;
    /// The server will not answer for this name.
    pub const REFUSED: u8 = 5;
}

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;

/// The mnemonic of a record type, `TYPE<n>` for the others.
#[must_use]
pub fn type_name(qtype: u16) -> String {
    match qtype {
        rtype::A => "A".to_owned(),
        rtype::NS => "NS".to_owned(),
        rtype::CNAME => "CNAME".to_owned(),
        rtype::SOA => "SOA".to_owned(),
        rtype::MX => "MX".to_owned(),
        rtype::TXT => "TXT".to_owned(),
        rtype::AAAA => "AAAA".to_owned(),
        rtype::ANY => "ANY".to_owned(),
        n => format!("TYPE{n}"),
    }
}

/// A name: its labels as received, case kept.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

/// Why a name given as text is not a host name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a name is labels of 1 to 63 of a-z, 0-9 and `-` (not first or last), joined by dots, \
     at most 253 characters"
)]
pub struct BadName;

impl Name {
    /// A host name from text: ASCII letters, digits and `-`, labels of 1 to
    /// 63, at most 253 characters; one trailing dot is allowed. Kept in
    /// lowercase.
    ///
    /// # Errors
    ///
    /// [`BadName`].
    pub fn host(text: &str) -> Result<Self, BadName> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() || text.len() > 253 {
            return Err(BadName);
        }
        let mut labels = Vec::new();
        for label in text.split('.') {
            let ok = !label.is_empty()
                && label.len() <= MAX_LABEL
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !ok {
                return Err(BadName);
            }
            labels.push(label.to_ascii_lowercase().into_bytes());
        }
        Ok(Self { labels })
    }

    /// The labels, leftmost first.
    #[must_use]
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Octets on the wire.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    /// The labels left of `zone` when this name is `zone` or under it,
    /// compared without case; `None` otherwise.
    #[must_use]
    pub fn under<'a>(&'a self, zone: &Self) -> Option<&'a [Vec<u8>]> {
        let n = self.labels.len().checked_sub(zone.labels.len())?;
        let same = self.labels[n..]
            .iter()
            .zip(&zone.labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
        same.then(|| &self.labels[..n])
    }

    /// The same name, compared without case.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        self.labels.len() == other.labels.len() && self.under(other).is_some()
    }

    /// The name in master-file form, without the trailing dot: a `.` or
    /// `\` in a label is escaped with `\`, any byte outside `!` to `~` is
    /// `\DDD`. The root is `.`.
    #[must_use]
    pub fn presentation(&self) -> String {
        if self.labels.is_empty() {
            return ".".to_owned();
        }
        let mut out = String::new();
        for (i, label) in self.labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            for &b in label {
                match b {
                    b'.' | b'\\' => {
                        out.push('\\');
                        out.push(char::from(b));
                    }
                    0x21..=0x7e => out.push(char::from(b)),
                    _ => {
                        let _ = write!(out, "\\{b:03}");
                    }
                }
            }
        }
        out
    }

    /// The name on the wire, uncompressed.
    fn encode(&self, out: &mut Vec<u8>) {
        for label in &self.labels {
            out.push(u8::try_from(label.len()).unwrap_or(0));
            out.extend_from_slice(label);
        }
        out.push(0);
    }

    /// The name on the wire, its `zone` suffix as a pointer to `at` (where
    /// `zone` is written already); uncompressed when it is not under `zone`.
    fn encode_under(&self, zone: &Self, at: u16, out: &mut Vec<u8>) {
        match self.under(zone) {
            Some(prefix) => {
                for label in prefix {
                    out.push(u8::try_from(label.len()).unwrap_or(0));
                    out.extend_from_slice(label);
                }
                out.extend_from_slice(&(0xc000 | at).to_be_bytes());
            }
            None => self.encode(out),
        }
    }

    /// Bytes of [`Self::encode_under`].
    fn encoded_under_len(&self, zone: &Self) -> usize {
        self.under(zone).map_or_else(
            || self.wire_len(),
            |prefix| prefix.iter().map(|l| 1 + l.len()).sum::<usize>() + 2,
        )
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.presentation())
    }
}

/// Why a message could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It ended inside a field.
    #[error("the message ends early")]
    Short,
    /// A label of a reserved kind (0x40 or 0x80).
    #[error("a label of an unknown kind")]
    LabelKind,
    /// A pointer that does not point strictly backwards into the message.
    #[error("a compression pointer that does not point back")]
    Pointer,
    /// More than [`MAX_JUMPS`] pointers.
    #[error("too many compression pointers")]
    Jumps,
    /// A name longer than [`MAX_NAME`] octets.
    #[error("a name longer than 255 octets")]
    NameLength,
    /// Not the answer that was asked for.
    #[error("not the answer to this query")]
    Mismatch,
}

fn u16_at(msg: &[u8], at: usize) -> Result<u16, Malformed> {
    let bytes = msg.get(at..at.checked_add(2).ok_or(Malformed::Short)?);
    let bytes = bytes.ok_or(Malformed::Short)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Reads the name at `start`; returns it and the offset just past it where
/// it was written (past its first pointer, if any).
///
/// # Errors
///
/// [`Malformed`]; never a panic, never a loop.
pub fn read_name(msg: &[u8], start: usize) -> Result<(Name, usize), Malformed> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end = None;
    let mut jumps = 0;
    let mut octets = 1;
    loop {
        let len = *msg.get(pos).ok_or(Malformed::Short)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                end.get_or_insert(pos + 1);
                break;
            }
            0x00 => {
                let len = usize::from(len);
                let label = msg.get(pos + 1..pos + 1 + len).ok_or(Malformed::Short)?;
                octets += 1 + len;
                if octets > MAX_NAME {
                    return Err(Malformed::NameLength);
                }
                labels.push(label.to_vec());
                pos += 1 + len;
            }
            0xc0 => {
                let low = *msg.get(pos + 1).ok_or(Malformed::Short)?;
                let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                // Strictly backwards and past the header: each jump lowers
                // the position, so a chain of pointers ends.
                if target >= pos || target < HEADER {
                    return Err(Malformed::Pointer);
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return Err(Malformed::Jumps);
                }
                end.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return Err(Malformed::LabelKind),
        }
    }
    Ok((Name { labels }, end.unwrap_or(pos + 1)))
}

/// How a query is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// One datagram.
    Udp,
    /// A length-prefixed message on a TCP connection.
    Tcp,
}

impl Transport {
    /// `udp` or `tcp`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    /// Whether a source that came this way is verified (bn-1at0): over TCP
    /// the handshake shows the peer receives at its address; a UDP
    /// datagram's source address is a claim anyone can forge. The one rule
    /// for interactions and the unmatched path.
    #[must_use]
    pub const fn verifies_source(self) -> bool {
        matches!(self, Self::Tcp)
    }
}

/// One question read from a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query<'a> {
    /// The id.
    pub id: u16,
    /// The header flags as received.
    pub flags: u16,
    /// The query name, as received.
    pub name: Name,
    /// The type.
    pub qtype: u16,
    /// The class.
    pub qclass: u16,
    /// The question's bytes, as received (from offset 12).
    pub question: &'a [u8],
}

/// Why a message was dropped unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// Shorter than a header.
    Short,
    /// Longer than [`MAX_QUERY`].
    Oversized,
    /// A response, not a query: never answered, so two servers cannot loop.
    Response,
}

/// What a message is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// One question.
    Query(Query<'a>),
    /// Answered with a bare header and this code (`FORMERR` or `NOTIMP`).
    Error {
        /// The id.
        id: u16,
        /// The flags as received.
        flags: u16,
        /// The code.
        rcode: u8,
    },
    /// Not answered.
    Dropped(Dropped),
}

/// Reads one query (module docs).
#[must_use]
pub fn parse_query(msg: &[u8]) -> Parsed<'_> {
    if msg.len() > MAX_QUERY {
        return Parsed::Dropped(Dropped::Oversized);
    }
    let (Ok(id), Ok(flags), Ok(qdcount)) = (u16_at(msg, 0), u16_at(msg, 2), u16_at(msg, 4)) else {
        return Parsed::Dropped(Dropped::Short);
    };
    if msg.len() < HEADER {
        return Parsed::Dropped(Dropped::Short);
    }
    if flags & FLAG_QR != 0 {
        return Parsed::Dropped(Dropped::Response);
    }
    let error = |rcode| Parsed::Error { id, flags, rcode };
    if (flags >> 11) & 0xf != 0 {
        return error(rcode::NOTIMP);
    }
    if qdcount != 1 {
        return error(rcode::FORMERR);
    }
    let Ok((name, end)) = read_name(msg, HEADER) else {
        return error(rcode::FORMERR);
    };
    let (Ok(qtype), Ok(qclass)) = (u16_at(msg, end), u16_at(msg, end + 2)) else {
        return error(rcode::FORMERR);
    };
    Parsed::Query(Query {
        id,
        flags,
        name,
        qtype,
        qclass,
        question: &msg[HEADER..end + 4],
    })
}

fn header(id: u16, query_flags: u16, rcode: u8, aa: bool, tc: bool, qd: u16, an: u16) -> Vec<u8> {
    let mut flags = FLAG_QR | (query_flags & FLAG_RD) | u16::from(rcode & 0xf);
    if aa {
        flags |= FLAG_AA;
    }
    if tc {
        flags |= FLAG_TC;
    }
    let mut out = Vec::with_capacity(MAX_UDP_ANSWER);
    for field in [id, flags, qd, an, 0, 0] {
        out.extend_from_slice(&field.to_be_bytes());
    }
    out
}

/// The bare answer to a [`Parsed::Error`]: a header, no question.
#[must_use]
pub fn error_answer(id: u16, flags: u16, rcode: u8) -> Vec<u8> {
    header(id, flags, rcode, false, false, 0, 0)
}

/// Where a name is relative to the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// Not at or under the domain: `REFUSED`.
    Outside,
    /// The domain itself.
    Apex,
    /// Under the domain; the leftmost label, as received.
    Under(&'a [u8]),
}

/// What the server answers for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    domain: Name,
    ns: Vec<Name>,
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
    serial: u32,
}

/// Why a zone cannot be served.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZoneError {
    /// No `--ns`.
    #[error("--dns needs at least one --ns name for the apex NS and SOA answers")]
    NoNs,
    /// No `--public-ip`.
    #[error("--dns needs at least one --public-ip address to answer A and AAAA with")]
    NoAddress,
    /// An answer would pass [`ANSWER_EXTRA`].
    #[error(
        "the {what} answer would hold {bytes} bytes of records, more than {ANSWER_EXTRA}: \
         give fewer or shorter --ns names, or fewer --public-ip addresses"
    )]
    TooLarge {
        /// Which answer.
        what: &'static str,
        /// Its size.
        bytes: usize,
    },
}

/// The pointer to the question name, which always starts at offset 12.
const QNAME_AT: u16 = 12;

impl Zone {
    /// A zone for `domain`, answering the apex with `ns` and every name with
    /// `addresses`; `serial` is the SOA serial.
    ///
    /// # Errors
    ///
    /// [`ZoneError`] when there is nothing to answer with, or when an answer
    /// would pass [`ANSWER_EXTRA`].
    pub fn new(
        domain: Name,
        ns: Vec<Name>,
        addresses: &[IpAddr],
        serial: u32,
    ) -> Result<Self, ZoneError> {
        if ns.is_empty() {
            return Err(ZoneError::NoNs);
        }
        if addresses.is_empty() {
            return Err(ZoneError::NoAddress);
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in addresses {
            match ip.to_canonical() {
                IpAddr::V4(a) if !v4.contains(&a) => v4.push(a),
                IpAddr::V6(a) if !v6.contains(&a) => v6.push(a),
                _ => {}
            }
        }
        let zone = Self {
            domain,
            ns,
            v4,
            v6,
            serial,
        };
        for (what, qtype) in [
            ("A", rtype::A),
            ("AAAA", rtype::AAAA),
            ("NS", rtype::NS),
            ("SOA", rtype::SOA),
        ] {
            let bytes = zone.records(qtype, true).1.len();
            if bytes > ANSWER_EXTRA {
                return Err(ZoneError::TooLarge { what, bytes });
            }
        }
        Ok(zone)
    }

    /// The domain.
    #[must_use]
    pub const fn domain(&self) -> &Name {
        &self.domain
    }

    /// The `--ns` names.
    #[must_use]
    pub fn ns(&self) -> &[Name] {
        &self.ns
    }

    /// Where `name` is.
    #[must_use]
    pub fn place<'a>(&self, name: &'a Name) -> Place<'a> {
        match name.under(&self.domain) {
            None => Place::Outside,
            Some([]) => Place::Apex,
            Some(prefix) => Place::Under(&prefix[0]),
        }
    }

    /// The answer records for `qtype` at the apex or under it, and their
    /// count.
    fn records(&self, qtype: u16, apex: bool) -> (u16, Vec<u8>) {
        let mut out = Vec::new();
        let mut count = 0_u16;
        let mut record = |out: &mut Vec<u8>, rr: u16, ttl: u32, data: &[u8]| {
            out.extend_from_slice(&(0xc000 | QNAME_AT).to_be_bytes());
            out.extend_from_slice(&rr.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(data);
            count += 1;
        };
        match qtype {
            rtype::A => {
                for a in &self.v4 {
                    record(&mut out, rtype::A, LABEL_TTL, &a.octets());
                }
            }
            rtype::AAAA => {
                for a in &self.v6 {
                    record(&mut out, rtype::AAAA, LABEL_TTL, &a.octets());
                }
            }
            rtype::NS if apex => {
                for ns in &self.ns {
                    let mut data = Vec::with_capacity(ns.encoded_under_len(&self.domain));
                    ns.encode_under(&self.domain, QNAME_AT, &mut data);
                    record(&mut out, rtype::NS, APEX_TTL, &data);
                }
            }
            rtype::SOA if apex => {
                let mut data = Vec::new();
                self.ns[0].encode_under(&self.domain, QNAME_AT, &mut data);
                // The mailbox hostmaster.<domain>.
                data.push(10);
                data.extend_from_slice(b"hostmaster");
                data.extend_from_slice(&(0xc000 | QNAME_AT).to_be_bytes());
                for field in [self.serial, 3600, 600, 86_400, 0] {
                    data.extend_from_slice(&field.to_be_bytes());
                }
                record(&mut out, rtype::SOA, APEX_TTL, &data);
            }
            _ => {}
        }
        (count, out)
    }

    /// The whole answer to `query` (module docs): over UDP it goes through
    /// [`udp_reply`] before it is sent.
    #[must_use]
    pub fn answer(&self, query: &Query<'_>) -> Vec<u8> {
        let place = self.place(&query.name);
        let (rcode, aa, (count, records)) = match place {
            Place::Outside => (rcode::REFUSED, false, (0, Vec::new())),
            Place::Apex | Place::Under(_) if query.qclass == CLASS_IN => (
                rcode::NOERROR,
                true,
                self.records(query.qtype, place == Place::Apex),
            ),
            Place::Apex | Place::Under(_) => (rcode::NOERROR, true, (0, Vec::new())),
        };
        let mut out = header(query.id, query.flags, rcode, aa, false, 1, count);
        out.extend_from_slice(query.question);
        out.extend_from_slice(&records);
        out
    }
}

/// The most a UDP reply to `query_len` bytes may hold: [`UDP_RATIO`] times
/// it, and never more than [`MAX_UDP_ANSWER`].
#[must_use]
pub fn udp_bound(query_len: usize) -> usize {
    query_len.saturating_mul(UDP_RATIO).min(MAX_UDP_ANSWER)
}

/// Whether `reply` has `TC` set.
#[must_use]
pub fn is_truncated(reply: &[u8]) -> bool {
    u16_at(reply, 2).is_ok_and(|flags| flags & FLAG_TC != 0)
}

/// `reply` as it may go out over UDP to the sender of `query`.
///
/// This is the one place the UDP size bound is kept (module docs):
/// `reply` itself when it fits [`udp_bound`], else its header with `TC`
/// set, no records, and its question when that fits (it is copied from the
/// query, so it does). `None` when not even a header fits (a query shorter
/// than a header gets no reply anyway).
#[must_use]
pub fn udp_reply(query: &[u8], reply: Vec<u8>) -> Option<Vec<u8>> {
    let bound = udp_bound(query.len());
    if reply.len() <= bound {
        return Some(reply);
    }
    if bound < HEADER || reply.len() < HEADER {
        return None;
    }
    let question = (u16_at(&reply, 4) == Ok(1))
        .then(|| read_name(&reply, HEADER).ok())
        .flatten()
        .map(|(_, end)| end + 4)
        .filter(|&end| end <= reply.len() && end <= bound);
    let mut out = reply;
    out.truncate(question.unwrap_or(HEADER));
    let [tc, _] = FLAG_TC.to_be_bytes();
    out[2] |= tc;
    out[4..6].copy_from_slice(&u16::from(question.is_some()).to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// A query for `name` and `qtype` with recursion desired, as a stub
/// resolver sends it.
#[must_use]
pub fn build_query(id: u16, name: &Name, qtype: u16) -> Vec<u8> {
    let mut out = header(id, FLAG_RD, 0, false, false, 1, 0);
    // A query, not a response.
    out[2] &= 0x7f;
    name.encode(&mut out);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// One answer record the delegation check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// A name server.
    Ns(Name),
    /// An address.
    Addr(IpAddr),
}

/// A response to a [`build_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The response code.
    pub rcode: u8,
    /// `TC` was set: ask again over TCP. A truncated response's records are
    /// not read, so `records` is empty.
    pub truncated: bool,
    /// The NS, A and AAAA records of the answer section that answer the
    /// question ([`answer_records`]).
    pub records: Vec<Record>,
}

/// Reads the response to the query `id` for `name` and `qtype`.
///
/// The header and the question are checked first. When `TC` is set the
/// answer section is not read at all: a truncated response may end inside
/// it, and the caller asks again over TCP (review th-1e96xo: a cut answer
/// section made the response unreadable, so the retry never happened).
///
/// # Errors
///
/// [`Malformed`]: [`Malformed::Mismatch`] when it answers another query.
pub fn parse_response(msg: &[u8], id: u16, name: &Name, qtype: u16) -> Result<Response, Malformed> {
    let flags = u16_at(msg, 2)?;
    if u16_at(msg, 0)? != id || flags & FLAG_QR == 0 || (flags >> 11) & 0xf != 0 {
        return Err(Malformed::Mismatch);
    }
    let (qd, an) = (u16_at(msg, 4)?, u16_at(msg, 6)?);
    if qd != 1 {
        return Err(Malformed::Mismatch);
    }
    let (asked, end) = read_name(msg, HEADER)?;
    if !asked.same(name) || u16_at(msg, end)? != qtype || u16_at(msg, end + 2)? != CLASS_IN {
        return Err(Malformed::Mismatch);
    }
    let rcode = u8::try_from(flags & 0xf).unwrap_or(0);
    if flags & FLAG_TC != 0 {
        return Ok(Response {
            rcode,
            truncated: true,
            records: Vec::new(),
        });
    }
    Ok(Response {
        rcode,
        truncated: false,
        records: answer_records(msg, end + 4, an, name, qtype)?,
    })
}

/// The records of the `an` answer records from `pos` that answer `name`
/// and `qtype`: class IN, that type, and an owner that is `name` itself,
/// compared label by label without case ([`Name::same`]).
///
/// This is the one place the crate reads answer records. A record of
/// another owner is skipped whatever its type and data: it answers some
/// other name (review th-spdaa5: an NS record owned by `unrelated.test`
/// counted as the domain's delegation, and an A record of another name as
/// the name server's address). A CNAME is not followed, and the records of
/// its target are owned by another name, so they are skipped too: an NS
/// name must not be an alias (RFC 2181 section 10.3), and a zone apex holds
/// NS and SOA records, so it cannot be one.
fn answer_records(
    msg: &[u8],
    mut pos: usize,
    an: u16,
    name: &Name,
    qtype: u16,
) -> Result<Vec<Record>, Malformed> {
    let mut records = Vec::new();
    // Each record takes at least 11 bytes, so the loop ends with the
    // message whatever `an` says.
    for _ in 0..an {
        let (owner, at) = read_name(msg, pos)?;
        let rr = u16_at(msg, at)?;
        let class = u16_at(msg, at + 2)?;
        let len = usize::from(u16_at(msg, at + 8)?);
        let data_at = at + 10;
        let data = msg.get(data_at..data_at + len).ok_or(Malformed::Short)?;
        pos = data_at + len;
        if class != CLASS_IN || rr != qtype || !owner.same(name) {
            continue;
        }
        match rr {
            rtype::NS => {
                let (ns, ns_end) = read_name(msg, data_at)?;
                if ns_end != data_at + len {
                    return Err(Malformed::Short);
                }
                records.push(Record::Ns(ns));
            }
            rtype::A => {
                let octets: [u8; 4] = data.try_into().map_err(|_| Malformed::Short)?;
                records.push(Record::Addr(IpAddr::from(octets)));
            }
            rtype::AAAA => {
                let octets: [u8; 16] = data.try_into().map_err(|_| Malformed::Short)?;
                records.push(Record::Addr(IpAddr::from(octets)));
            }
            _ => {}
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone() -> Zone {
        Zone::new(
            Name::host("oob.example.net").expect("name"),
            vec![
                Name::host("ns1.oob.example.net").expect("name"),
                Name::host("ns2.elsewhere.test").expect("name"),
            ],
            &[
                "192.0.2.7".parse().expect("ip"),
                "2001:db8::7".parse().expect("ip"),
            ],
            7,
        )
        .expect("zone")
    }

    fn query(name: &[u8], qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split(|&b| b == b'.') {
            out.push(u8::try_from(label.len()).expect("short"));
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    fn answer_of(msg: &[u8]) -> Vec<u8> {
        match parse_query(msg) {
            Parsed::Query(q) => zone().answer(&q),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_label_name_gets_the_public_address_case_kept() {
        let q = query(b"AbCdEfGh.OOB.Example.NET", rtype::A);
        let a = answer_of(&q);
        assert_eq!(&a[..2], &[0x12, 0x34]);
        // QR, AA, RD; NOERROR.
        assert_eq!(u16_at(&a, 2), Ok(0x8500));
        assert_eq!(u16_at(&a, 6), Ok(1));
        // The question as received (0x20 case kept).
        assert_eq!(&a[12..q.len()], &q[12..]);
        assert_eq!(&a[a.len() - 4..], &[192, 0, 2, 7]);
        let resp = parse_response(
            &a,
            0x1234,
            &Name::host("abcdefgh.oob.example.net").expect("n"),
            rtype::A,
        )
        .expect("response");
        assert_eq!(
            resp.records,
            vec![Record::Addr("192.0.2.7".parse().expect("ip"))]
        );
    }

    #[test]
    fn the_apex_answers_ns_and_soa_and_reads_back() {
        let a = answer_of(&query(b"oob.example.net", rtype::NS));
        let resp = parse_response(&a, 0x1234, zone().domain(), rtype::NS).expect("response");
        assert_eq!(
            resp.records,
            vec![
                Record::Ns(Name::host("ns1.oob.example.net").expect("n")),
                Record::Ns(Name::host("ns2.elsewhere.test").expect("n")),
            ]
        );
        let soa = answer_of(&query(b"oob.example.net", rtype::SOA));
        assert_eq!(u16_at(&soa, 6), Ok(1));
        // Under the apex there is no NS, and unknown types are empty.
        for t in [rtype::NS, rtype::TXT, rtype::MX, rtype::ANY, 999] {
            let a = answer_of(&query(b"x.oob.example.net", t));
            assert_eq!(u16_at(&a, 2), Ok(0x8500), "{t}");
            assert_eq!(u16_at(&a, 6), Ok(0), "{t}");
        }
    }

    #[test]
    fn outside_the_zone_is_refused_with_no_records() {
        for name in [&b"example.net"[..], b"oob.example.org", b"xoob.example.net"] {
            let q = query(name, rtype::A);
            let a = answer_of(&q);
            assert_eq!(u16_at(&a, 2), Ok(0x8105), "{name:?}");
            assert_eq!(u16_at(&a, 6), Ok(0));
            assert_eq!(a.len(), q.len());
        }
    }

    #[test]
    fn a_long_udp_answer_is_truncated_never_over_512() {
        // A 255-octet name under a long domain asked for AAAA: the question
        // alone is 271 bytes, the records past 512 for many addresses.
        let domain = format!("{}.{}.example", "d".repeat(60), "e".repeat(60));
        let ips: Vec<IpAddr> = (1..=9_u16)
            .map(|i| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
            .collect();
        let zone = Zone::new(
            Name::host(&domain).expect("domain"),
            vec![Name::host("ns1.example").expect("ns")],
            &ips,
            1,
        )
        .expect("zone");
        let mut name = String::new();
        while name.len() + domain.len() < 240 {
            name.push_str("abcdefghij.");
        }
        name.push_str(&domain);
        let q = query(name.as_bytes(), rtype::AAAA);
        let Parsed::Query(parsed) = parse_query(&q) else {
            panic!("query")
        };
        let full = zone.answer(&parsed);
        assert!(full.len() > MAX_UDP_ANSWER);
        assert!(full.len() <= q.len() + ANSWER_EXTRA);
        assert!(full.len() < 2 * q.len(), "under the ratio, over 512");
        let udp = udp_reply(&q, full).expect("a reply");
        assert!(udp.len() <= MAX_UDP_ANSWER);
        assert_eq!(udp.len(), q.len(), "truncated: the question only");
        assert!(is_truncated(&udp));
    }

    #[test]
    fn a_udp_reply_is_at_most_twice_its_query_for_every_kind() {
        // The largest sets the bound allows: 16 A, 9 AAAA, NS records of
        // 252 bytes.
        let full = Zone::new(
            Name::host("oob.test").expect("d"),
            ["a", "b", "c"]
                .iter()
                .map(|c| Name::host(&format!("{}.example", c.repeat(50))).expect("ns"))
                .chain(["ns1.oob.test", "ns2.oob.test"].map(|n| Name::host(n).expect("ns")))
                .collect(),
            &(1..=16_u8)
                .map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
                .chain(
                    (1..=9_u16).map(|i| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i))),
                )
                .collect::<Vec<_>>(),
            1,
        )
        .expect("zone");
        let one = Zone::new(
            Name::host("oob.test").expect("d"),
            vec![Name::host("ns1.oob.test").expect("ns")],
            &[
                "192.0.2.1".parse().expect("ip"),
                "2001:db8::1".parse().expect("ip"),
            ],
            1,
        )
        .expect("zone");
        let mut root = query(b"", rtype::A);
        root.truncate(HEADER);
        root.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut notimp = query(b"x.oob.test", rtype::A);
        notimp[2] |= 0x10;
        let headers_only = {
            let mut m = query(b"x.oob.test", rtype::A);
            m.truncate(HEADER);
            m
        };
        // (query, records over TCP with the full zone, fits UDP with one
        // address each).
        let cases: Vec<(Vec<u8>, u16, bool)> = vec![
            (query(b"x.oob.test", rtype::A), 16, true),
            (query(b"x.oob.test", rtype::AAAA), 9, true),
            (query(b"oob.test", rtype::NS), 5, true),
            (query(b"oob.test", rtype::SOA), 1, false),
            (query(b"x.oob.test", rtype::TXT), 0, true),
            (root, 0, true),
            (notimp, 0, true),
            (headers_only, 0, true),
        ];
        for (q, records, fits_one) in cases {
            for (zone, fits) in [(&full, records == 0), (&one, fits_one)] {
                let reply = match parse_query(&q) {
                    Parsed::Query(parsed) => zone.answer(&parsed),
                    Parsed::Error { id, flags, rcode } => error_answer(id, flags, rcode),
                    Parsed::Dropped(why) => panic!("{why:?}"),
                };
                let whole = reply.clone();
                let udp = udp_reply(&q, reply).expect("a reply");
                assert!(
                    udp.len() <= 2 * q.len(),
                    "{q:?}: {} > 2 x {}",
                    udp.len(),
                    q.len()
                );
                assert!(udp.len() <= MAX_UDP_ANSWER);
                assert_eq!(&udp[..2], &q[..2], "the id");
                if fits {
                    assert_eq!(udp, whole, "{q:?}: sent whole");
                } else {
                    assert!(is_truncated(&udp), "{q:?}");
                    assert_eq!(u16_at(&udp, 6), Ok(0));
                    assert_eq!(udp.len(), q.len(), "the question alone");
                }
            }
            // The whole answer, as TCP sends it, has every record.
            if let Parsed::Query(parsed) = parse_query(&q) {
                assert_eq!(u16_at(&full.answer(&parsed), 6), Ok(records), "{q:?}");
            }
        }
    }

    #[test]
    fn a_zone_whose_answer_would_pass_the_bound_is_refused() {
        let ns: Vec<Name> = (0..6)
            .map(|i| Name::host(&format!("{}{i}.other.test", "n".repeat(50))).expect("ns"))
            .collect();
        let err = Zone::new(
            Name::host("oob.test").expect("d"),
            ns,
            &["192.0.2.1".parse().expect("ip")],
            1,
        );
        assert!(
            matches!(err, Err(ZoneError::TooLarge { what: "NS", .. })),
            "{err:?}"
        );
        let ips: Vec<IpAddr> = (1..=17_u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
            .collect();
        let err = Zone::new(
            Name::host("oob.test").expect("d"),
            vec![Name::host("ns.oob.test").expect("ns")],
            &ips,
            1,
        );
        assert!(
            matches!(err, Err(ZoneError::TooLarge { what: "A", .. })),
            "{err:?}"
        );
    }

    #[test]
    fn errors_and_drops() {
        let good = query(b"a.oob.example.net", rtype::A);
        // Short, oversized, a response.
        assert_eq!(parse_query(&good[..11]), Parsed::Dropped(Dropped::Short));
        assert_eq!(parse_query(&[]), Parsed::Dropped(Dropped::Short));
        let mut big = good.clone();
        big.resize(MAX_QUERY + 1, 0);
        assert_eq!(parse_query(&big), Parsed::Dropped(Dropped::Oversized));
        let mut response = good.clone();
        response[2] |= 0x80;
        assert_eq!(parse_query(&response), Parsed::Dropped(Dropped::Response));
        // Two questions, none, another opcode.
        for (qd, want) in [(2_u8, rcode::FORMERR), (0, rcode::FORMERR)] {
            let mut m = good.clone();
            m[5] = qd;
            assert!(matches!(parse_query(&m), Parsed::Error { rcode, .. } if rcode == want));
        }
        let mut m = good.clone();
        m[2] |= 0x10; // opcode 2
        assert!(matches!(
            parse_query(&m),
            Parsed::Error {
                rcode: rcode::NOTIMP,
                ..
            }
        ));
        let bare = error_answer(0x1234, 0x0100, rcode::FORMERR);
        assert_eq!(bare.len(), HEADER);
        // Every cut of a good query is dropped or an error, never a panic.
        for cut in 0..good.len() {
            let parsed = parse_query(&good[..cut]);
            assert!(!matches!(parsed, Parsed::Query(_)), "{cut}: {parsed:?}");
        }
    }

    #[test]
    fn pointers_must_point_back() {
        let mut m = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        // A pointer to itself.
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(read_name(&m, 12), Err(Malformed::Pointer));
        assert!(matches!(
            parse_query(&m),
            Parsed::Error {
                rcode: rcode::FORMERR,
                ..
            }
        ));
        // Forwards.
        let mut m = vec![0; 12];
        m.extend_from_slice(&[0xc0, 20, 0, 1, 0, 1, 0, 0, 1, b'a', 0]);
        assert_eq!(read_name(&m, 12), Err(Malformed::Pointer));
        // Into the header.
        let mut m = vec![0; 12];
        m.extend_from_slice(&[0xc0, 2]);
        assert_eq!(read_name(&m, 12), Err(Malformed::Pointer));
        // Two pointers pointing at each other.
        let mut m = vec![0; 12];
        m.extend_from_slice(&[0xc0, 14, 0xc0, 12]);
        assert_eq!(read_name(&m, 14), Err(Malformed::Pointer));
        // A backward chain longer than MAX_JUMPS.
        let mut m = vec![0; 12];
        m.extend_from_slice(&[1, b'a', 0]);
        for i in 0..=MAX_JUMPS {
            let target = if i == 0 { 12 } else { 15 + 2 * (i - 1) };
            m.extend_from_slice(&u16::try_from(0xc000 | target).expect("ptr").to_be_bytes());
        }
        let last = m.len() - 2;
        assert_eq!(read_name(&m, last), Err(Malformed::Jumps));
        // A legal backward pointer reads.
        let mut m = vec![0; 12];
        m.extend_from_slice(&[1, b'a', 0, 1, b'b', 0xc0, 12]);
        let (name, end) = read_name(&m, 15).expect("name");
        assert_eq!(name.presentation(), "b.a");
        assert_eq!(end, m.len());
        // Reserved label kinds.
        let mut m = vec![0; 12];
        m.extend_from_slice(&[0x40, 0]);
        assert_eq!(read_name(&m, 12), Err(Malformed::LabelKind));
    }

    #[test]
    fn a_name_past_255_octets_is_refused() {
        let mut m = vec![0; 12];
        for _ in 0..5 {
            m.push(63);
            m.extend_from_slice(&[b'a'; 63]);
        }
        m.push(0);
        assert_eq!(read_name(&m, 12), Err(Malformed::NameLength));
        // Through pointers too: a short label pointing back at a long name.
        let mut m = vec![0; 12];
        for _ in 0..3 {
            m.push(63);
            m.extend_from_slice(&[b'a'; 63]);
        }
        m.push(0);
        m.push(63);
        m.extend_from_slice(&[b'b'; 63]);
        m.extend_from_slice(&[0xc0, 12]);
        let start = 12 + 3 * 64 + 1;
        assert_eq!(read_name(&m, start), Err(Malformed::NameLength));
    }

    /// A deterministic generator: no new crate for fuzzing.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u8 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0.to_be_bytes()[0]
        }
    }

    #[test]
    fn random_and_mutated_messages_never_panic() {
        let mut rng = Lcg(0x5eed);
        let zone = zone();
        let seeds = [
            query(b"abc.oob.example.net", rtype::A),
            query(b"oob.example.net", rtype::SOA),
            build_query(7, zone.domain(), rtype::NS),
        ];
        for round in 0..20_000 {
            let mut m = if round % 3 == 0 {
                let len = usize::from(rng.next()) * 2;
                (0..len).map(|_| rng.next()).collect::<Vec<u8>>()
            } else {
                let mut m = seeds[round % seeds.len()].clone();
                for _ in 0..=usize::from(rng.next() % 4) {
                    let at = usize::from(rng.next()) % m.len();
                    m[at] = rng.next();
                }
                if rng.next().is_multiple_of(4) {
                    let cut = usize::from(rng.next()) % m.len();
                    m.truncate(cut);
                }
                m
            };
            if rng.next().is_multiple_of(8) {
                // Pointer soup.
                m.extend((0..16).map(|i| if i % 2 == 0 { 0xc0 } else { rng.next() }));
            }
            let reply = match parse_query(&m) {
                Parsed::Query(q) => Some(zone.answer(&q)),
                Parsed::Error { id, flags, rcode } => Some(error_answer(id, flags, rcode)),
                Parsed::Dropped(_) => None,
            };
            if let Some(a) = reply {
                assert!(a.len() <= m.len() + ANSWER_EXTRA);
                if let Some(udp) = udp_reply(&m, a) {
                    assert!(udp.len() <= udp_bound(m.len()));
                }
            }
            let _ = parse_response(&m, 7, zone.domain(), rtype::NS);
            for start in [0, 12, m.len() / 2] {
                let _ = read_name(&m, start);
            }
        }
    }

    #[test]
    fn presentation_escapes() {
        let mut m = vec![0; 12];
        m.extend_from_slice(&[4, b'a', b'.', b'\\', 0x07, 3, b'B', b'c', 0xff, 0]);
        let (name, _) = read_name(&m, 12).expect("name");
        assert_eq!(name.presentation(), "a\\.\\\\\\007.Bc\\255");
        assert_eq!(Name::default().presentation(), ".");
    }

    #[test]
    fn host_names() {
        assert_eq!(
            Name::host("OOB.Example.net.").expect("ok").presentation(),
            "oob.example.net"
        );
        for bad in [
            "",
            ".",
            "a..b",
            "-a.b",
            "a-.b",
            "a_b.c",
            "a b",
            &"a".repeat(64),
            "é.x",
        ] {
            assert_eq!(Name::host(bad), Err(BadName), "{bad}");
        }
    }

    /// A response to `query(name, qtype)` (id 0x1234) with these flags,
    /// `an` as the answer count, and `rest` after the question.
    fn response(name: &[u8], qtype: u16, flags: u16, an: u16, rest: &[u8]) -> Vec<u8> {
        let mut m = query(name, qtype);
        m[2..4].copy_from_slice(&flags.to_be_bytes());
        m[6..8].copy_from_slice(&an.to_be_bytes());
        m.extend_from_slice(rest);
        m
    }

    /// One record: `owner` uncompressed, class IN, TTL 60.
    fn rr(owner: &[u8], rtype: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for label in owner.split(|&b| b == b'.') {
            out.push(u8::try_from(label.len()).expect("short"));
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&60_u32.to_be_bytes());
        out.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn ns_data(name: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Name::host(std::str::from_utf8(name).expect("ascii"))
            .expect("name")
            .encode(&mut out);
        out
    }

    /// Review th-1e96xo: a truncated response whose answer section ends
    /// early (here: one record announced, none sent, and one cut inside
    /// its data) still reads as truncated, so the caller asks over TCP.
    #[test]
    fn tc_is_read_before_the_answer_records() {
        let name = Name::host("oob.test").expect("n");
        let cut = rr(b"oob.test", rtype::NS, &ns_data(b"ns.oob.test"));
        for qtype in [rtype::NS, rtype::A, rtype::AAAA] {
            for rest in [&[][..], &cut[..cut.len() - 3]] {
                let m = response(b"oob.test", qtype, 0x8380, 1, rest);
                let got = parse_response(&m, 0x1234, &name, qtype).expect("readable");
                assert!(got.truncated, "{qtype}");
                assert_eq!(got.records, Vec::new(), "{qtype}");
                // Without TC the same bytes are cut.
                let m = response(b"oob.test", qtype, 0x8180, 1, rest);
                assert_eq!(
                    parse_response(&m, 0x1234, &name, qtype),
                    Err(Malformed::Short)
                );
            }
        }
        // A truncated response to another question is still not this one.
        let m = response(b"other.test", rtype::NS, 0x8380, 1, &[]);
        assert_eq!(
            parse_response(&m, 0x1234, &name, rtype::NS),
            Err(Malformed::Mismatch)
        );
    }

    /// Review th-spdaa5: only records owned by the name asked count, in
    /// any case; another owner's NS, A or AAAA record is skipped, and so is
    /// a CNAME and the records of its target.
    #[test]
    fn only_records_of_the_name_asked_count() {
        let name = Name::host("oob.test").expect("n");
        let mut rest = rr(b"unrelated.test", rtype::NS, &ns_data(b"ns.oob.test"));
        rest.extend(rr(b"OOB.Test", rtype::NS, &ns_data(b"ns1.oob.test")));
        rest.extend(rr(b"x.oob.test", rtype::NS, &ns_data(b"ns2.oob.test")));
        rest.extend(rr(b"test", rtype::NS, &ns_data(b"ns3.oob.test")));
        let m = response(b"oob.test", rtype::NS, 0x8180, 4, &rest);
        let got = parse_response(&m, 0x1234, &name, rtype::NS).expect("response");
        assert_eq!(
            got.records,
            vec![Record::Ns(Name::host("ns1.oob.test").expect("n"))]
        );

        let ns1 = Name::host("ns1.oob.test").expect("n");
        let mut rest = rr(b"unrelated.test", rtype::A, &[192, 0, 2, 9]);
        rest.extend(rr(b"ns1.oob.test", rtype::CNAME, &ns_data(b"alias.test")));
        rest.extend(rr(b"alias.test", rtype::A, &[192, 0, 2, 8]));
        rest.extend(rr(b"NS1.oob.test", rtype::A, &[192, 0, 2, 7]));
        let m = response(b"ns1.oob.test", rtype::A, 0x8180, 4, &rest);
        let got = parse_response(&m, 0x1234, &ns1, rtype::A).expect("response");
        assert_eq!(
            got.records,
            vec![Record::Addr("192.0.2.7".parse().expect("ip"))]
        );

        let six = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let rest = rr(b"unrelated.test", rtype::AAAA, &six);
        let m = response(b"ns1.oob.test", rtype::AAAA, 0x8180, 1, &rest);
        let got = parse_response(&m, 0x1234, &ns1, rtype::AAAA).expect("response");
        assert_eq!(got.records, Vec::new());
    }
}
