//! The server name of a TLS `ClientHello`, read from the socket before the
//! handshake (bn-qmt1; notes/oob-layout.md, section 11).
//!
//! `--https` records a handshake whose SNI carries a minted label even when
//! no request follows. rustls refuses some hellos before it reports their
//! server name (no `signature_algorithms`, TLS 1.0, a compression method
//! other than null), so the name is read here, from the raw bytes, whatever
//! rustls then makes of them. [`read`] reads the handshake records that
//! carry the `ClientHello` (it may span records) into a buffer of at most
//! [`MAX_HELLO`] bytes, and [`Replay`] gives those bytes to the TLS acceptor
//! first, so rustls reads exactly the stream the client sent.
//!
//! The parser is for hostile input: every length is checked against what
//! remains, and nothing panics. It does not look at the versions, the cipher
//! suites or the other extensions. A first record that is no handshake (an
//! SSLv2-compatible hello among them), a first message that is no
//! `ClientHello`, a length that does not add up, two `server_name`
//! extensions, or a name that is no host name all give no name.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use asupersync::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};

use crate::dns::Name;

/// Most bytes read ahead for a `ClientHello`, record headers included.
///
/// It is the largest hello rustls accepts, so a hello rustls reads is never
/// one this reader gives up on (review th-3izu3c, round 2). Past it the
/// hello gives no name, and rustls refuses it too.
///
/// rustls 0.23.46 buffers at most `0xffff` bytes of records while it joins a
/// handshake message, headers included (`MAX_HANDSHAKE_SIZE` in
/// `DeframerVecBuffer::prepare_read`, src/msgs/deframer/buffers.rs), and
/// refuses more with "message buffer full". Its other bound, a message body
/// of at most `0xffff` bytes (src/msgs/deframer/handshake.rs), is never the
/// one reached first: the headers alone take such a hello past the buffer.
/// Neither is public; the test `max_hello_is_the_rustls_limit` pins this
/// value against rustls itself.
pub const MAX_HELLO: usize = 0xffff;

/// A TLS record header: type, version, length.
const RECORD_HEADER: usize = 5;
/// The record type of handshake messages.
const HANDSHAKE: u8 = 22;
/// Most bytes of a record's fragment (RFC 8446, section 5.1).
const MAX_FRAGMENT: usize = 1 << 14;
/// A handshake header: type, 24-bit length.
const MESSAGE_HEADER: usize = 4;
/// The handshake type of a `ClientHello`.
const CLIENT_HELLO: u8 = 1;
/// The `server_name` extension (RFC 6066, section 3).
const SERVER_NAME: u16 = 0;
/// The `host_name` entry of a `server_name` list.
const HOST_NAME: u8 = 0;

/// What [`Reader::step`] needs next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// At most this many more bytes (never past [`MAX_HELLO`]).
    More(usize),
    /// The hello is read, or cannot be: its host name, if it has one.
    Done(Option<String>),
}

/// The records of one `ClientHello`, as they arrive.
#[derive(Debug, Default)]
pub struct Reader {
    /// Every byte read, to replay.
    raw: Vec<u8>,
    /// The next byte of `raw` to look at.
    at: usize,
    /// Bytes left in the current record's fragment.
    left: usize,
    /// The handshake bytes of the fragments so far.
    message: Vec<u8>,
    /// It gave up at [`MAX_HELLO`].
    over_limit: bool,
}

impl Reader {
    /// Adds bytes read from the socket.
    pub fn push(&mut self, bytes: &[u8]) {
        self.raw.extend_from_slice(bytes);
    }

    /// Every byte pushed.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.raw
    }

    /// Whether it gave up because the hello is longer than [`MAX_HELLO`].
    #[must_use]
    pub const fn over_limit(&self) -> bool {
        self.over_limit
    }

    /// What the bytes so far make of the hello.
    pub fn step(&mut self) -> Step {
        loop {
            if self.left == 0 {
                let Some(header) = self.raw.get(self.at..self.at + RECORD_HEADER) else {
                    return self.more(self.at + RECORD_HEADER - self.raw.len());
                };
                let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
                if header[0] != HANDSHAKE || len == 0 || len > MAX_FRAGMENT {
                    return Step::Done(None);
                }
                self.at += RECORD_HEADER;
                self.left = len;
            }
            let have = self.raw.len() - self.at;
            if have == 0 {
                return self.more(self.left);
            }
            let take = have.min(self.left);
            self.message
                .extend_from_slice(&self.raw[self.at..self.at + take]);
            self.at += take;
            self.left -= take;
            if let Some(header) = self.message.get(..MESSAGE_HEADER) {
                if header[0] != CLIENT_HELLO {
                    return Step::Done(None);
                }
                let len = u32::from_be_bytes([0, header[1], header[2], header[3]]);
                let need = usize::try_from(len).unwrap_or(usize::MAX) + MESSAGE_HEADER;
                if need > MAX_HELLO {
                    self.over_limit = true;
                    return Step::Done(None);
                }
                if let Some(message) = self.message.get(MESSAGE_HEADER..need) {
                    // `at` is the hello's bytes on the wire, headers included.
                    if self.at > MAX_HELLO {
                        self.over_limit = true;
                        return Step::Done(None);
                    }
                    return Step::Done(server_name(message));
                }
            }
        }
    }

    /// `want` more bytes, bounded by [`MAX_HELLO`].
    fn more(&mut self, want: usize) -> Step {
        match MAX_HELLO.saturating_sub(self.raw.len()).min(want) {
            0 => {
                self.over_limit = true;
                Step::Done(None)
            }
            n => Step::More(n),
        }
    }
}

/// What [`read`] read.
#[derive(Debug, Default)]
pub struct Hello {
    /// Every byte read, to give rustls first ([`Replay`]).
    pub bytes: Vec<u8>,
    /// The host name of the `server_name` extension, lowercase.
    pub sni: Option<String>,
    /// The reader gave up at [`MAX_HELLO`].
    pub over_limit: bool,
}

/// Reads one `ClientHello` from `stream`, at most [`MAX_HELLO`] bytes and
/// never past the hello. A close or an error before it ends gives no name.
/// The caller bounds the time.
pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Hello {
    let mut reader = Reader::default();
    let mut chunk = vec![0_u8; 4096];
    let sni = loop {
        match reader.step() {
            Step::Done(sni) => break sni,
            Step::More(want) => {
                let want = want.min(chunk.len());
                match stream.read(&mut chunk[..want]).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => reader.push(&chunk[..n]),
                }
            }
        }
    };
    Hello {
        over_limit: reader.over_limit(),
        bytes: reader.into_bytes(),
        sni,
    }
}

/// A cursor over hostile bytes: every read is checked.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    /// A vector with a `u8` length.
    fn short(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n)
    }

    /// A vector with a `u16` length.
    fn long(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }

    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The host name of a `ClientHello` body (the message without its header).
#[must_use]
pub fn server_name(body: &[u8]) -> Option<String> {
    let mut c = Cursor(body);
    c.take(2 + 32)?; // the legacy version and the random
    c.short()?; // the session id
    c.long()?; // the cipher suites
    c.short()?; // the compression methods
    if c.is_empty() {
        return None; // no extensions
    }
    let mut extensions = Cursor(c.long()?);
    if !c.is_empty() {
        return None;
    }
    let mut found = None;
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.long()?;
        if kind == usize::from(SERVER_NAME) {
            if found.is_some() {
                return None;
            }
            found = Some(host_name(data));
        }
    }
    found.flatten()
}

/// The first `host_name` of a `server_name` extension, if it is a host name.
fn host_name(data: &[u8]) -> Option<String> {
    let mut c = Cursor(data);
    let mut list = Cursor(c.long()?);
    if !c.is_empty() {
        return None;
    }
    while !list.is_empty() {
        let kind = list.u8()?;
        let name = list.long()?;
        if kind == usize::from(HOST_NAME) {
            let text = std::str::from_utf8(name).ok()?;
            return Name::host(text).ok().map(|n| n.presentation());
        }
    }
    None
}

/// `inner`, with the bytes [`read`] took from it read first; writes go
/// straight to `inner`.
#[derive(Debug)]
pub struct Replay<S> {
    head: Vec<u8>,
    at: usize,
    inner: S,
}

impl<S> Replay<S> {
    /// Replays `head`, then reads `inner`.
    #[must_use]
    pub const fn new(head: Vec<u8>, inner: S) -> Self {
        Self { head, at: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let rest = &this.head[this.at..];
        if rest.is_empty() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        this.at += n;
        if this.at == this.head.len() {
            this.head = Vec::new();
            this.at = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ClientHello` from rustls itself, in one record, for `sni`.
    fn rustls_hello(sni: &str) -> Vec<u8> {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
        let mut conn =
            rustls::ClientConnection::new(std::sync::Arc::new(config), name).expect("client");
        let mut out = Vec::new();
        conn.write_tls(&mut out).expect("hello");
        out
    }

    fn feed(bytes: &[u8]) -> Step {
        let mut reader = Reader::default();
        reader.push(bytes);
        reader.step()
    }

    /// `message` (a handshake message) in records of at most `size` bytes.
    fn in_records(message: &[u8], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in message.chunks(size) {
            out.extend_from_slice(&[HANDSHAKE, 3, 1]);
            out.extend_from_slice(&u16::try_from(part.len()).expect("u16").to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    /// A TLS 1.2 `ClientHello` for `sni` in records of at most `size` bytes
    /// that are exactly `raw` bytes on the wire: a padding extension makes up
    /// the size.
    fn hello_of(raw: usize, sni: &str, size: usize) -> Vec<u8> {
        let base = message(sni, 0);
        let mut pad = 0;
        loop {
            let len = base.len() + 4 + pad;
            let wire = len + RECORD_HEADER * len.div_ceil(size);
            if wire >= raw {
                assert_eq!(wire, raw, "no padding gives exactly {raw} bytes");
                let bytes = in_records(&message(sni, pad), size);
                assert_eq!(bytes.len(), raw);
                return bytes;
            }
            pad += 1;
        }
    }

    /// A hand-built TLS 1.2 `ClientHello` message, with a padding extension
    /// of `pad` bytes when `pad` is not 0.
    fn message(sni: &str, pad: usize) -> Vec<u8> {
        let be = |n: usize| u16::try_from(n).expect("u16").to_be_bytes();
        let mut list = vec![HOST_NAME];
        list.extend_from_slice(&be(sni.len()));
        list.extend_from_slice(sni.as_bytes());
        let mut ext = vec![0, 0];
        ext.extend_from_slice(&be(list.len() + 2));
        ext.extend_from_slice(&be(list.len()));
        ext.extend_from_slice(&list);
        ext.extend_from_slice(&[0, 10, 0, 4, 0, 2, 0, 0x17]); // groups: p256
        ext.extend_from_slice(&[0, 11, 0, 2, 1, 0]); // point formats
        ext.extend_from_slice(&[0, 13, 0, 4, 0, 2, 4, 3]); // ecdsa_secp256r1_sha256
        if pad > 0 {
            ext.extend_from_slice(&[0, 21]);
            ext.extend_from_slice(&be(pad));
            ext.resize(ext.len() + pad, 0);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0xc0, 0x2b, 1, 0]);
        body.extend_from_slice(&be(ext.len()));
        body.extend_from_slice(&ext);
        let len = u32::try_from(body.len()).expect("len").to_be_bytes();
        let mut out = vec![CLIENT_HELLO, len[1], len[2], len[3]];
        out.extend_from_slice(&body);
        out
    }

    /// What rustls's `Acceptor` (the same record reader a server connection
    /// has) makes of `bytes`: the server name, or why it refused.
    fn rustls_reads(bytes: &[u8]) -> Result<Option<String>, String> {
        let mut acceptor = rustls::server::Acceptor::default();
        let mut rd = bytes;
        loop {
            match acceptor.read_tls(&mut rd) {
                Ok(0) => return Err("no complete hello".to_owned()),
                Ok(_) => {}
                Err(e) => return Err(e.to_string()),
            }
            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    return Ok(accepted.client_hello().server_name().map(str::to_owned));
                }
                Ok(None) => {}
                Err((e, _)) => return Err(e.to_string()),
            }
        }
    }

    /// [`MAX_HELLO`] is the largest hello rustls reads: at it, rustls and
    /// this reader both read the name; one byte past it, both refuse. For
    /// records of 16 KiB and of 1000 bytes, since record headers count.
    #[test]
    fn max_hello_is_the_rustls_limit() {
        let want = Some("abc.oob.test".to_owned());
        for size in [MAX_FRAGMENT, 1000] {
            let at = hello_of(MAX_HELLO, "abc.oob.test", size);
            assert_eq!(rustls_reads(&at), Ok(want.clone()), "records of {size}");
            assert_eq!(feed(&at), Step::Done(want.clone()), "records of {size}");
            let over = hello_of(MAX_HELLO + 1, "abc.oob.test", size);
            assert_eq!(
                rustls_reads(&over),
                Err("message buffer full".to_owned()),
                "records of {size}"
            );
            assert_eq!(feed(&over), Step::Done(None), "records of {size}");
        }
    }

    #[test]
    fn a_hello_gives_its_name_whole_by_byte_and_split_in_records() {
        let hello = rustls_hello("Abc.Oob.Test");
        let want = Step::Done(Some("abc.oob.test".to_owned()));
        assert_eq!(feed(&hello), want);
        let mut reader = Reader::default();
        let mut step = reader.step();
        for b in &hello {
            assert!(matches!(step, Step::More(n) if n > 0), "{step:?}");
            reader.push(std::slice::from_ref(b));
            step = reader.step();
        }
        assert_eq!(step, want);
        assert_eq!(reader.into_bytes(), hello, "every byte kept for rustls");
        let message = &hello[RECORD_HEADER..];
        for size in [1, 2, 7, 40, 100] {
            assert_eq!(feed(&in_records(message, size)), want, "records of {size}");
        }
    }

    /// The fuzz-style bound: no prefix of a hello, and no prefix of its
    /// body, panics; a prefix never gives a name, and the reader never asks
    /// past what the hello still needs.
    #[test]
    fn every_truncation_is_safe() {
        let hello = rustls_hello("abc.oob.test");
        for n in 0..hello.len() {
            match feed(&hello[..n]) {
                Step::More(want) => assert!(n + want <= hello.len(), "{n} {want}"),
                Step::Done(name) => panic!("a prefix of {n} gave {name:?}"),
            }
        }
        let body = &hello[RECORD_HEADER + MESSAGE_HEADER..];
        for n in 0..body.len() {
            assert_eq!(server_name(&body[..n]), None, "body prefix {n}");
        }
        // Seeded byte flips: no panic, whatever the result.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..20_000 {
            let mut bytes = hello.clone();
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let len = u64::try_from(bytes.len()).expect("len");
                let at = usize::try_from(seed % len).expect("index");
                bytes[at] = seed.to_be_bytes()[0];
            }
            let _ = feed(&bytes);
            let _ = server_name(&bytes[RECORD_HEADER + MESSAGE_HEADER..]);
        }
    }

    #[test]
    fn what_is_no_hello_gives_no_name() {
        let hello = rustls_hello("abc.oob.test");
        // SSLv2-compatible, an alert, an empty or oversized fragment.
        assert_eq!(feed(&[0x80, 0x2e, 1, 3, 1, 0, 0x15]), Step::Done(None));
        assert_eq!(feed(&[21, 3, 3, 0, 2, 2, 40]), Step::Done(None));
        assert_eq!(feed(&[22, 3, 1, 0, 0]), Step::Done(None));
        assert_eq!(feed(&[22, 3, 1, 0x40, 1]), Step::Done(None));
        // A first message that is no ClientHello (a ServerHello).
        let mut other = hello.clone();
        other[RECORD_HEADER] = 2;
        assert_eq!(feed(&other), Step::Done(None));
        // A record of another type inside the hello.
        let message = &hello[RECORD_HEADER..];
        let mut split = in_records(&message[..10], 10);
        split.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
        assert_eq!(feed(&split), Step::Done(None));
        // A hello declared past the cap is refused at once.
        assert_eq!(feed(&[22, 3, 1, 0, 4, 1, 1, 0, 0]), Step::Done(None));
        // Names that are no host names.
        for bad in ["", "a..b", "-a.oob.test", "a b.test", "é.test"] {
            let mut list = vec![HOST_NAME];
            list.extend_from_slice(&u16::try_from(bad.len()).expect("u16").to_be_bytes());
            list.extend_from_slice(bad.as_bytes());
            let mut data = u16::try_from(list.len())
                .expect("u16")
                .to_be_bytes()
                .to_vec();
            data.extend_from_slice(&list);
            assert_eq!(host_name(&data), None, "{bad:?}");
        }
        let long = format!("{}.test", "a.".repeat(130));
        assert!(long.len() > 253);
        let mut list = vec![HOST_NAME];
        list.extend_from_slice(&u16::try_from(long.len()).expect("u16").to_be_bytes());
        list.extend_from_slice(long.as_bytes());
        let mut data = u16::try_from(list.len())
            .expect("u16")
            .to_be_bytes()
            .to_vec();
        data.extend_from_slice(&list);
        assert_eq!(host_name(&data), None, "over 253 bytes");
    }

    /// Handshake records of one byte each, which never end a hello within
    /// the cap: the reader stops at exactly the cap.
    #[test]
    fn the_reader_never_reads_past_the_cap() {
        let mut reader = Reader::default();
        let mut message = vec![CLIENT_HELLO, 0, 0xff, 0xf0]; // 65 520 bytes
        message.resize(MAX_HELLO, 0);
        let stream = in_records(&message, 1);
        let mut at = 0;
        let step = loop {
            match reader.step() {
                Step::More(want) => {
                    let end = (at + want).min(stream.len());
                    reader.push(&stream[at..end]);
                    at = end;
                }
                done @ Step::Done(_) => break done,
            }
        };
        assert_eq!(step, Step::Done(None));
        assert_eq!(reader.into_bytes().len(), MAX_HELLO);
    }
}
