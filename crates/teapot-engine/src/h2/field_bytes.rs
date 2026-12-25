//! Keep the native stream state machine and its HPACK validation while retaining
//! octets that its text-valued Header cannot distinguish from UTF-8.

use std::collections::BTreeMap;

use asupersync::bytes::Bytes;
use asupersync::http::h2::{Frame, Header};
use teapot_core::flow::Headers;
use veilway_hpack::decoder::{Decoder, DecoderError};
use veilway_hpack::encoder::encode_integer_into;

pub(super) struct FieldDecoder {
    decoder: Decoder<'static>,
    block: Vec<u8>,
}

impl FieldDecoder {
    pub(super) fn new(table_size: u32) -> Self {
        let mut decoder = Decoder::new();
        decoder.set_max_allowed_table_size(table_size as usize);
        decoder.set_max_table_size(table_size as usize);
        Self {
            decoder,
            block: Vec::new(),
        }
    }

    pub(super) fn collect(&mut self, frame: &Frame) -> bool {
        match frame {
            Frame::Headers(h) => {
                self.block.clear();
                self.block.extend_from_slice(&h.header_block);
                h.end_headers
            }
            Frame::Continuation(c) => {
                self.block.extend_from_slice(&c.header_block);
                c.end_headers
            }
            _ => false,
        }
    }

    /// Drops a block that was not decoded, as its connection ends.
    pub(super) fn forget(&mut self) {
        self.block = Vec::new();
    }

    // Consume even sections discarded by the stream state machine. They may
    // install indexed entries used by a later stream.
    pub(super) fn finish(
        &mut self,
        expected: Option<&[Header]>,
        limit: u32,
    ) -> Result<BTreeMap<usize, Vec<u8>>, ()> {
        let mut opaque = BTreeMap::new();
        let mut size = 0usize;
        let mut index = 0;
        // Not kept until the next block, which may never come.
        let block = std::mem::take(&mut self.block);
        let result = self.decoder.decode_with_cb(&block, |name, value| {
            size = size.saturating_add(32 + name.len() + value.len());
            if size > limit as usize {
                return false;
            }
            if let Some(fields) = expected {
                let Some(field) = fields.get(index) else {
                    return false;
                };
                if name.as_ref() != field.name.as_bytes() {
                    return false;
                }
                if std::str::from_utf8(&value).is_err() {
                    opaque.insert(index, value.into_owned());
                } else if value.as_ref() != field.value.as_bytes() {
                    return false;
                }
            }
            index += 1;
            true
        });
        // RFC 7541 allows an empty section containing only a leading size
        // update. The decoder applied it before returning SizeUpdateAtEnd.
        match result {
            Ok(()) => {}
            Err(DecoderError::SizeUpdateAtEnd) if index == 0 => {}
            Err(_) => return Err(()),
        }
        if expected.is_some_and(|fields| fields.len() != index) {
            return Err(());
        }
        Ok(opaque)
    }
}

// These literals leave the connection encoder's dynamic table untouched.
// Encode the entire regular section in order, including duplicate fields.
pub(super) fn literal_fields(fields: &Headers) -> Bytes {
    let mut block = Vec::new();
    for field in fields {
        block.push(0x10); // literal, never indexed, new name
        for bytes in [field.name(), field.value()] {
            encode_integer_into(bytes.len(), 7, 0, &mut block).expect("writing to Vec");
            block.extend_from_slice(bytes);
        }
    }
    Bytes::from(block)
}
