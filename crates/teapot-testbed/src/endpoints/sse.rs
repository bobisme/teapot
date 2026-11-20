//! A server-sent-event stream that stays open and emits on a timer.

use std::io;

use super::chunked::encode_chunk;
use crate::server::{Conn, Next, Request, Stream};

/// `/sse?count=0&interval_ms=1000&framing=chunked|close`
///
/// Sends the head and the first event at once, then one event per interval:
/// `id: n`, `event: tick`, `data: n`. `count=0` (the default) never ends; the stream
/// stops when the peer goes away or the task is cancelled. With `framing=close` the
/// body is delimited by closing the connection instead of chunking.
///
/// # Errors
/// Fails when the transport fails, which is how a closed peer shows up.
pub async fn events<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let count = req.param_u64("count", 0);
    let interval = req.param_ms("interval_ms", 1000, 3_600_000);
    let chunked = req.param("framing") != Some("close");
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n",
    );
    if chunked {
        head.push_str("Transfer-Encoding: chunked\r\n");
    } else {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    conn.send(head.as_bytes()).await?;
    if req.is_head() {
        return Ok(Next::Close);
    }
    let mut n = 0u64;
    loop {
        if conn.cx.is_cancel_requested() {
            return Ok(Next::Close);
        }
        let event = format!("id: {n}\nevent: tick\ndata: {n}\n\n").into_bytes();
        if chunked {
            conn.send(&encode_chunk(&event)).await?;
        } else {
            conn.send(&event).await?;
        }
        n += 1;
        if count != 0 && n >= count {
            break;
        }
        conn.pause(interval).await;
    }
    if chunked {
        conn.send(b"0\r\n\r\n").await?;
        Ok(Next::after(req))
    } else {
        Ok(Next::Close)
    }
}
