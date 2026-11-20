//! A decompression bomb: small on the wire, large once decoded. The compressed
//! bytes are produced when the request arrives; nothing large is stored.

use std::io::{self, Write};

use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};

use crate::server::{Conn, Next, Request, Stream};

/// Largest decoded size `/bomb` will advertise, in MiB.
pub const MAX_MIB: u64 = 1024;

/// Compress `mib` MiB of zero bytes. `gzip` selects gzip framing, otherwise zlib
/// (`Content-Encoding: deflate`). The output is about a thousandth of the input.
///
/// # Errors
/// Fails if the encoder does.
pub fn bomb_bytes(mib: u64, gzip: bool) -> io::Result<Vec<u8>> {
    let zeros = vec![0u8; 1024 * 1024];
    if gzip {
        let mut enc = GzEncoder::new(Vec::new(), Compression::new(6));
        for _ in 0..mib {
            enc.write_all(&zeros)?;
        }
        enc.finish()
    } else {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(6));
        for _ in 0..mib {
            enc.write_all(&zeros)?;
        }
        enc.finish()
    }
}

/// `/bomb?mib=64&enc=gzip|deflate`: a small response that decodes to `mib` MiB.
///
/// A `Content-Length` response whose body is [`bomb_bytes`], with `Content-Encoding` set to `enc` and the decoded size in
/// `X-Decoded-Length`. The body is compressed when the request arrives (CPU time
/// on the serving task, roughly proportional to `mib`); only the compressed bytes,
/// about a thousandth of the decoded size, are held. At most [`MAX_MIB`].
///
/// # Errors
/// Fails when the transport or the encoder fails.
pub async fn bomb<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let mib = req.param_u64("mib", 64).clamp(1, MAX_MIB);
    let gzip = req.param("enc") != Some("deflate");
    let body = bomb_bytes(mib, gzip)?;
    let decoded = (mib * 1024 * 1024).to_string();
    conn.respond(
        req,
        200,
        &[
            ("Content-Type", "text/plain"),
            ("Content-Encoding", if gzip { "gzip" } else { "deflate" }),
            ("X-Decoded-Length", &decoded),
        ],
        &body,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn small_on_the_wire_large_decoded() {
        let gz = bomb_bytes(8, true).expect("encode");
        assert!(gz.len() < 64 * 1024, "{}", gz.len());
        let mut n = 0u64;
        let mut dec = flate2::read::GzDecoder::new(&gz[..]);
        let mut buf = vec![0u8; 65536];
        loop {
            let k = dec.read(&mut buf).expect("decode");
            if k == 0 {
                break;
            }
            assert!(buf[..k].iter().all(|b| *b == 0));
            n += k as u64;
        }
        assert_eq!(n, 8 * 1024 * 1024);
        let z = bomb_bytes(1, false).expect("encode");
        assert_eq!(z[0] & 0x0f, 8, "zlib header");
    }
}
