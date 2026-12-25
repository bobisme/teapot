//! HTTP/1 and HTTP/2 field projection. The source codec validates framing
//! before translation, and both transports carry the same body octets.

use crate::codec::head::TargetForm;
use crate::codec::serialize::{Forwarding, Message, NextHop, Start, write_head};
use crate::flow::{Destination, Headers, HttpVersion, Request, RequestLine, Scheme, WireBytes};

/// Request control data and ordered fields of an outbound HEADERS block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFields {
    /// Request method.
    pub method: String,
    /// Origin-form path and query, or `*` for OPTIONS.
    pub path: String,
    /// The exact authority for stream admission.
    pub authority: String,
    /// Lowercase regular fields with their value octets.
    pub regular: Headers,
}

/// Projects a request that has passed the HTTP/1 framing checks. Reuses the
/// HTTP/1 writer for target rewriting, validation and framing correction.
///
/// # Errors
///
/// The head cannot be serialized safely or has no HTTP/2 representation.
pub fn prepare_request(
    request: &Request,
    mut forwarding: Forwarding,
) -> Result<RequestFields, String> {
    forwarding.next_hop = NextHop::Origin;
    let mut line = request.line.clone().ok_or("missing request line")?;
    line.version = HttpVersion::Http11;
    let message = Message {
        start: Start::Request(&line),
        headers: &request.headers,
        anomalies: &request.anomalies,
    };
    let written =
        write_head(&message, &forwarding, &mut Vec::new()).map_err(|error| error.to_string())?;
    line.target = WireBytes(written.target.ok_or("missing request target")?);
    let mut fields = prepared_request(&line, &written.headers).map_err(str::to_owned)?;
    // Advertise that this hop can forward trailers when the client asked for
    // them. The HTTP/1 writer removed the incoming hop's TE field.
    if request.headers.get(b"te").is_some_and(|value| {
        trim_ows(value).eq_ignore_ascii_case(b"trailers") && request.headers.count(b"te") == 1
    }) {
        fields.regular.push("te", "trailers");
    }
    Ok(fields)
}

/// Builds the HTTP/2 fields of an already prepared origin-form request.
///
/// # Errors
///
/// The request has invalid control data or fields.
pub fn prepared_request(
    line: &RequestLine,
    headers: &Headers,
) -> Result<RequestFields, &'static str> {
    let method = std::str::from_utf8(line.method.as_bytes()).map_err(|_| "invalid method")?;
    let path = std::str::from_utf8(line.target.as_bytes()).map_err(|_| "invalid path")?;
    if !valid_target(method.as_bytes(), path.as_bytes()) {
        return Err("HTTP/2 requests need an origin-form path or OPTIONS *");
    }
    let authority = wire_authority(line, headers)?;
    let mut regular = http1_fields(headers, false)?;
    regular.remove_all(b"host");
    Ok(RequestFields {
        method: method.to_owned(),
        path: path.to_owned(),
        authority,
        regular,
    })
}

/// The authority a request carries on the wire (bn-wgw2).
///
/// It is its one `Host` header, trimmed, or the authority of an
/// absolute-form target when there is no `Host`. HTTP/1 writes it as
/// `Host`, and HTTP/2 sends it as `:authority` ([`prepared_request`] takes
/// it from here), and the scan's endpoint check compares it
/// ([`same_authority`]), so the three cannot disagree.
///
/// # Errors
///
/// No authority, more than one `Host` header, an authority that is empty
/// or holds a byte that is not printable ASCII, or a `Host` that names
/// another authority than the absolute-form target does.
pub fn wire_authority(line: &RequestLine, headers: &Headers) -> Result<String, &'static str> {
    let mut hosts = headers.get_all(b"host");
    let host = hosts.next().map(trim_ows);
    if hosts.next().is_some() {
        return Err("invalid HTTP/2 authority");
    }
    let target = TargetForm::absolute_parts(line.target.as_bytes());
    let authority = match (host, target) {
        (Some(host), Some((scheme, url))) => {
            if !same_authority(host, url, scheme_of(scheme)) {
                return Err("the Host header names another authority than the target");
            }
            host
        }
        (Some(host), None) => host,
        (None, Some((_, url))) => trim_ows(url),
        (None, None) => return Err("HTTP/2 requires an authority"),
    };
    if authority.is_empty() || !authority.iter().all(u8::is_ascii_graphic) {
        return Err("invalid HTTP/2 authority");
    }
    std::str::from_utf8(authority)
        .map(str::to_owned)
        .map_err(|_| "invalid HTTP/2 authority")
}

const fn scheme_of(scheme: &[u8]) -> Scheme {
    if scheme.eq_ignore_ascii_case(b"https") {
        Scheme::Https
    } else {
        Scheme::Http
    }
}

/// Whether two authorities of a `scheme` request are one (bn-wgw2).
///
/// The host is read without case, an IP in its canonical form, the
/// scheme's default port written or not ([`Destination::of_authority`]).
/// Two that are not plain authorities are one only when they are the same
/// bytes up to ASCII case.
#[must_use]
pub fn same_authority(one: &[u8], other: &[u8], scheme: Scheme) -> bool {
    let (one, other) = (trim_ows(one), trim_ows(other));
    match (
        Destination::of_authority(one, scheme),
        Destination::of_authority(other, scheme),
    ) {
        (Some(a), Some(b)) => a == b,
        (None, None) => one.eq_ignore_ascii_case(other),
        _ => false,
    }
}

/// Builds an HTTP/1 request from validated HTTP/2 control data and fields.
/// Supplies Host from the authority and joins crumbs at the first Cookie.
///
/// # Errors
///
/// The method or target cannot be represented by an HTTP/1 request line.
pub fn request_to_http1(
    method: &[u8],
    path: &[u8],
    authority: &[u8],
    fields: &Headers,
) -> Result<(RequestLine, Headers), &'static str> {
    if !valid_target(method, path) {
        return Err("invalid HTTP/2 method or path");
    }
    let mut headers = Headers::with_capacity(fields.len() + 1);
    headers.push("host", authority);
    let cookies: Vec<_> = fields.get_all(b"cookie").collect();
    let mut joined = false;
    for field in fields {
        if field.is(b"host") {
            continue;
        }
        if field.is(b"cookie") {
            if !std::mem::replace(&mut joined, true) {
                headers.push("cookie", cookies.join(b"; ".as_slice()));
            }
        } else {
            headers.push(field.name(), field.value());
        }
    }
    Ok((
        RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(path),
            version: HttpVersion::Http11,
        },
        headers,
    ))
}

fn valid_target(method: &[u8], path: &[u8]) -> bool {
    let form = TargetForm::of(path);
    !method.is_empty()
        && method.iter().copied().all(token_byte)
        && !method.eq_ignore_ascii_case(b"CONNECT")
        && matches!(form, TargetForm::Origin | TargetForm::Asterisk)
        && form.suits(method)
        && path.iter().all(|&b| b.is_ascii_graphic() && b != b'#')
}

/// Checks a regular HTTP/2 field's name and value octets.
#[must_use]
pub fn valid_field(name: &[u8], value: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .copied()
            .all(|b| !b.is_ascii_uppercase() && token_byte(b))
        && !value.iter().any(|&b| (b < b' ' && b != b'\t') || b == 0x7f)
        && value.len() == trim_ows(value).len()
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Fields tied to the connection that have no HTTP/2 representation.
#[must_use]
pub const fn connection_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    )
}

/// Projects serialized HTTP/1 fields to HTTP/2. A permitted TE field must
/// advertise trailers only. Callers remove TE from response heads.
///
/// # Errors
///
/// A retained field is invalid for its section.
pub fn http1_fields(headers: &Headers, trailers: bool) -> Result<Headers, &'static str> {
    let nominated = connection_names(headers);
    let mut output = Headers::with_capacity(headers.len());
    for field in headers {
        let name = field.name().to_ascii_lowercase();
        let value = trim_ows(field.value());
        if connection_field(&name)
            || matches!(
                name.as_slice(),
                b"proxy-authorization" | b"proxy-authenticate" | b"proxy-authentication-info"
            )
            || nominated
                .iter()
                .any(|token| token.eq_ignore_ascii_case(&name))
        {
            continue;
        }
        if trailers && !valid_trailer(&name, value) {
            return Err("invalid HTTP/2 trailer field");
        }
        if !trailers && name == b"te" && !value.eq_ignore_ascii_case(b"trailers") {
            continue;
        }
        if !valid_field(&name, value) {
            return Err("invalid HTTP/2 field");
        }
        output.push(name, value);
    }
    Ok(output)
}

/// Projects trailing fields, dropping names nominated by the request or response head.
///
/// # Errors
///
/// A retained field is invalid for trailers.
pub fn http1_trailers(head: &Headers, trailers: &Headers) -> Result<Headers, &'static str> {
    let nominated = connection_names(head);
    let mut trailers = trailers.clone();
    trailers.retain(|field| !nominated.iter().any(|name| field.is(name)));
    http1_fields(&trailers, true)
}

/// A request's trailers as they are sent on: the one rule for every path, in
/// HTTP/1 and HTTP/2, relayed or sent by teapot (bn-347dj).
///
/// A trailer gets no say that a head field of its name would not have. The
/// rules for the head (who may get a credential, which identity a clearance
/// brings, what a session or an edit replaces) judge the head alone, and a
/// server may merge trailers into it. So a trailer they could be about is
/// refused, and nothing needs to be taken out of trailers later.
///
/// `heads` are the request's heads, as received and as sent on; a field their
/// `Connection` names is for that connection only and is left out, as it is
/// from the head. `session` are the header names sessions send.
///
/// # Errors
///
/// What to say of the refused request: a trailer has the name of a framing,
/// routing, connection or credential field, of a clearance's identity, of a
/// session's own header, or of a field the head has.
pub fn request_trailers(
    heads: &[&Headers],
    trailers: &Headers,
    session: &[String],
) -> Result<Headers, &'static str> {
    let refused = |name: &[u8]| {
        connection_field(name)
            || matches!(
                name,
                b"content-length"
                    | b"host"
                    | b"te"
                    | b"trailer"
                    | b"cookie"
                    | b"authorization"
                    | b"proxy-authorization"
                    | b"proxy-authenticate"
                    | b"proxy-authentication-info"
            )
            || crate::session::is_clearance_identity_header(name)
            || session
                .iter()
                .any(|own| own.as_bytes().eq_ignore_ascii_case(name))
    };
    let mut kept = Headers::with_capacity(trailers.len());
    for field in trailers {
        if refused(&field.name().to_ascii_lowercase()) {
            return Err(REFUSED_TRAILER);
        }
        let nominated = |head: &&Headers| connection_names(head).iter().any(|name| field.is(name));
        if heads.iter().any(nominated) {
            continue;
        }
        if heads.iter().any(|head| head.contains(field.name())) {
            return Err(REFUSED_TRAILER);
        }
        kept.push(field.name(), field.value());
    }
    Ok(kept)
}

const REFUSED_TRAILER: &str = "a request trailer has the name of a framing, routing, connection, credential or browser identity field, or of a field in the head, which is not allowed in trailers";

/// Checks a regular field permitted in an HTTP/2 trailer section.
#[must_use]
pub fn valid_trailer(name: &[u8], value: &[u8]) -> bool {
    !connection_field(name)
        && !matches!(name, b"content-length" | b"host" | b"te" | b"trailer")
        && valid_field(name, value)
}

fn connection_names(headers: &Headers) -> Vec<&[u8]> {
    headers
        .get_all(b"connection")
        .flat_map(|value| value.split(|&b| b == b','))
        .map(trim_ows)
        .filter(|name| !name.is_empty())
        .collect()
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index + 1);
    &value[start..end]
}

#[cfg(test)]
mod tests;
