//! Validate and project the semantic events from a native upstream stream.

use asupersync::http::h2::Header;
use teapot_core::codec::body::End;
use teapot_core::codec::chunked::Trailers;
use teapot_core::codec::framing::{Framing, decide_response};
use teapot_core::codec::head::{Head, MessageKind, ParsedBy, Refusal, StartLine};
use teapot_core::flow::{Headers, HttpVersion, StatusLine, WireBytes};
use teapot_core::http2_translate::{connection_field, valid_field, valid_trailer};

use super::driver::HeaderBlock;
use super::upstream::ResponseEvent;

#[derive(Default)]
pub(super) struct Validator {
    method: Vec<u8>,
    body_len: u64,
    declared: Option<u64>,
    forbidden: bool,
    head_seen: bool,
    trailers: Option<Headers>,
}

impl Validator {
    pub fn new(method: Vec<u8>) -> Self {
        Self {
            method,
            ..Self::default()
        }
    }

    pub const fn head_seen(&self) -> bool {
        self.head_seen
    }

    pub fn data(&mut self, len: usize) -> Result<(), &'static str> {
        if !self.head_seen || self.trailers.is_some() {
            return Err("unexpected HTTP/2 response DATA");
        }
        if self.forbidden && len != 0 {
            return Err("HTTP/2 response carried a forbidden body");
        }
        self.body_len = self.body_len.saturating_add(len as u64);
        if self
            .declared
            .is_some_and(|declared| self.body_len > declared)
        {
            return Err("HTTP/2 body exceeded its Content-Length");
        }
        Ok(())
    }

    pub fn trailers(&mut self, fields: Vec<Header>, raw: &HeaderBlock) -> Result<(), &'static str> {
        let mut trailers = Headers::default();
        for (index, field) in fields.into_iter().enumerate() {
            let value = raw.field_value(index, &field);
            if !valid_trailer(field.name.as_bytes(), value) {
                return Err("invalid HTTP/2 response trailer");
            }
            trailers.push(field.name.as_bytes(), value);
        }
        if !self.head_seen || self.forbidden || self.trailers.is_some() {
            return Err("unexpected HTTP/2 response trailers");
        }
        self.trailers = Some(trailers);
        Ok(())
    }

    pub fn end(&mut self) -> Result<End, &'static str> {
        if !self.head_seen {
            return Err("HTTP/2 response ended without a final head");
        }
        if self
            .declared
            .is_some_and(|declared| declared != self.body_len)
        {
            return Err("HTTP/2 body ended before its Content-Length");
        }
        Ok(End {
            body_len: self.body_len,
            wire_len: self.body_len,
            trailers: self.trailers.take().map(|headers| Trailers {
                headers,
                raw: Vec::new(),
                anomalies: Vec::new(),
            }),
            anomalies: Vec::new(),
        })
    }

    pub fn head(
        &mut self,
        headers: Vec<Header>,
        raw: &HeaderBlock,
    ) -> Result<ResponseEvent, &'static str> {
        if self.head_seen {
            return Err("HTTP/2 response repeated its final head");
        }
        self.head_seen = true;
        let (head, status, declared) = parse_head(headers, raw)?;
        if !(200..=599).contains(&status) {
            return Err("invalid HTTP/2 final status");
        }
        if status == 204 && declared.is_some() {
            return Err("HTTP/2 response status forbids Content-Length");
        }
        let decision = decide_response(&head, &self.method);
        let framing = match decision.framing {
            Framing::FixedLength(n) => {
                self.declared = Some(n);
                Framing::FixedLength(n)
            }
            Framing::Empty => {
                self.forbidden = true;
                Framing::Empty
            }
            Framing::UntilClose => Framing::Chunked,
            _ => return Err("invalid HTTP/2 response framing"),
        };
        Ok(ResponseEvent::Head(Box::new(head), framing))
    }

    pub fn interim(
        &self,
        headers: Vec<Header>,
        raw: &HeaderBlock,
    ) -> Result<ResponseEvent, &'static str> {
        let (head, status, declared) = parse_head(headers, raw)?;
        if self.head_seen
            || !(100..200).contains(&status)
            || status == 101
            || declared.is_some()
            || raw
                .frames()
                .first()
                .is_some_and(|frame| frame.flags() & 1 != 0)
        {
            return Err("invalid HTTP/2 informational response");
        }
        Ok(ResponseEvent::Interim(Box::new(head)))
    }
}

fn parse_head(
    headers: Vec<Header>,
    raw: &HeaderBlock,
) -> Result<(Head, u16, Option<u64>), &'static str> {
    let mut status = None;
    let mut regular = Headers::default();
    let mut declared = None;
    for (index, field) in headers.into_iter().enumerate() {
        let value = raw.field_value(index, &field);
        match field.name.as_str() {
            ":status"
                if status.is_none() && value.len() == 3 && value.iter().all(u8::is_ascii_digit) =>
            {
                status = field.value.parse::<u16>().ok();
            }
            "content-length" => {
                if declared.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                    return Err("invalid HTTP/2 response Content-Length");
                }
                declared = Some(
                    field
                        .value
                        .parse::<u64>()
                        .map_err(|_| "invalid HTTP/2 response Content-Length")?,
                );
                append(&mut regular, &field, value)?;
            }
            _ => append(&mut regular, &field, value)?,
        }
    }
    let status = status.ok_or("invalid HTTP/2 response status")?;
    let head = Head {
        kind: MessageKind::Response,
        start: StartLine::Response {
            line: StatusLine {
                version: HttpVersion::from_bytes(b"HTTP/2"),
                status,
                reason: WireBytes::from(""),
            },
        },
        headers: regular,
        raw: raw
            .frames()
            .iter()
            .flat_map(|f| f.bytes().iter().copied())
            .collect(),
        anomalies: Vec::new(),
        parsed_by: ParsedBy::Scanner(Refusal::Version),
    };
    Ok((head, status, declared))
}

fn append(headers: &mut Headers, field: &Header, value: &[u8]) -> Result<(), &'static str> {
    if !valid_field(field.name.as_bytes(), value)
        || connection_field(field.name.as_bytes())
        || field.name == "te"
    {
        return Err("invalid HTTP/2 response field");
    }
    headers.push(field.name.as_bytes().to_vec(), value.to_vec());
    Ok(())
}
