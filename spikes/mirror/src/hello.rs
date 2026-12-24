//! Reads a `ClientHello` as it came from the client.

/// What of a received hello is looked at.
#[derive(Debug, Clone)]
pub struct Hello {
    pub suites: Vec<u16>,
    /// In the order received.
    pub extensions: Vec<(u16, Vec<u8>)>,
}

/// RFC 8701: 0a0a, 1a1a, .. fafa.
pub const fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// The numbers in a list, without its length.
pub fn numbers(data: &[u8]) -> Vec<u16> {
    data.chunks_exact(2)
        .map(|two| u16::from_be_bytes([two[0], two[1]]))
        .collect()
}

/// The names in the body of the ALPN and ALPS extensions.
pub fn names(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut names = Reader(Reader(body).list(2)?);
    let mut out = Vec::new();
    while !names.0.is_empty() {
        out.push(names.list(1)?.to_vec());
    }
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], String> {
        if self.0.len() < size {
            return Err(format!("{size} bytes wanted, {} left", self.0.len()));
        }
        let (taken, rest) = self.0.split_at(size);
        self.0 = rest;
        Ok(taken)
    }

    fn number(&mut self, size: usize) -> Result<usize, String> {
        Ok(self
            .take(size)?
            .iter()
            .fold(0, |all, byte| all << 8 | usize::from(*byte)))
    }

    fn list(&mut self, size: usize) -> Result<&'a [u8], String> {
        let length = self.number(size)?;
        self.take(length)
    }
}

impl Hello {
    /// Reads a hello that is one whole TLS record.
    pub fn from_record(record: &[u8]) -> Result<Self, String> {
        let mut record = Reader(record);
        if record.number(1)? != 22 {
            return Err("not a handshake record".into());
        }
        record.take(2)?;
        let mut message = Reader(record.list(2)?);
        if message.number(1)? != 1 {
            return Err("not a ClientHello".into());
        }
        let mut body = Reader(message.list(3)?);
        body.take(2 + 32)?;
        body.list(1)?;
        let suites = numbers(body.list(2)?);
        body.list(1)?;
        let mut list = Reader(body.list(2)?);
        let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
        while !list.0.is_empty() {
            let kind = u16::try_from(list.number(2)?).map_err(|e| e.to_string())?;
            if extensions.iter().any(|(seen, _)| *seen == kind) {
                return Err(format!("extension {kind} twice"));
            }
            extensions.push((kind, list.list(2)?.to_vec()));
        }
        Ok(Self { suites, extensions })
    }

    pub fn body(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(found, _)| *found == kind)
            .map(|(_, body)| body.as_slice())
    }

    /// The offered application protocols.
    pub fn alpn(&self) -> Result<Vec<Vec<u8>>, String> {
        self.body(16).map_or_else(|| Ok(Vec::new()), names)
    }

    /// The offered key shares.
    pub fn shares(&self) -> Result<Vec<(u16, Vec<u8>)>, String> {
        let Some(body) = self.body(51) else {
            return Ok(Vec::new());
        };
        let mut shares = Reader(Reader(body).list(2)?);
        let mut out = Vec::new();
        while !shares.0.is_empty() {
            let group = u16::try_from(shares.number(2)?).map_err(|e| e.to_string())?;
            out.push((group, shares.list(2)?.to_vec()));
        }
        Ok(out)
    }
}
