//! Small HTTP/2 testbed peer over the same accepted stream used by HTTP/1.
//!
//! This is intentionally a loopback fixture, not a general-purpose server. It
//! exercises ALPN, the HTTP/2 framing/HPACK state machine, stream multiplexing,
//! and the testbed recorder. `/hello` is the stable interop response used by
//! curl, httpx, Node and Chromium.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use asupersync::Cx;
use asupersync::bytes::{Bytes, BytesMut};
use asupersync::codec::{Decoder, Encoder, Framed};
use asupersync::http::h2::connection::ReceivedFrame;
use asupersync::http::h2::frame::{DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_SIZE, parse_frame};
use asupersync::http::h2::{Connection, ErrorCode, Frame, FrameHeader, H2Error, Header, Settings};
use asupersync::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use asupersync::stream::Stream as _;

use super::{ClientHelloFacts, Conn, ConnHandle, MAX_BODY, MAX_HEAD, Stream, serve_requests};

const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_RESPONSE: usize = 16 * MAX_BODY;

type Response = (u16, Vec<Header>, Vec<u8>);
type Dispatch<'a> = Pin<Box<dyn Future<Output = io::Result<Response>> + Send + 'a>>;

enum Event {
    Frame(Option<Result<Frame, H2Error>>),
    Response(u32, io::Result<Response>),
}

/// Preserve every declared frame for the connection's sequencing checks.
/// `FrameCodec` skips extensions before returning the next recognized frame.
struct FixtureFrameCodec;

impl Decoder for FixtureFrameCodec {
    type Item = Frame;
    type Error = H2Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, H2Error> {
        if src.len() < FRAME_HEADER_SIZE {
            return Ok(None);
        }
        let payload_len = u32::from_be_bytes([0, src[0], src[1], src[2]]);
        if payload_len > DEFAULT_MAX_FRAME_SIZE {
            return Err(H2Error::frame_size(format!(
                "frame too large: {payload_len} > {DEFAULT_MAX_FRAME_SIZE}"
            )));
        }
        let frame_len = FRAME_HEADER_SIZE + payload_len as usize;
        if src.len() < frame_len {
            return Ok(None);
        }

        let mut encoded = src.split_to(frame_len);
        let header = FrameHeader::parse(&mut encoded)?;
        // The frame parser returns Frame::Unknown for extensions. Connection
        // can then reject one before SETTINGS or within a header block.
        parse_frame(&header, encoded.freeze()).map(Some)
    }
}

impl Encoder<Frame> for FixtureFrameCodec {
    type Error = H2Error;

    fn encode(&mut self, frame: Frame, dst: &mut BytesMut) -> Result<(), H2Error> {
        frame.encode(dst)
    }
}

struct RequestState {
    method: String,
    target: String,
    headers: Vec<Header>,
    body: Vec<u8>,
}

impl RequestState {
    fn from_headers(headers: &[Header]) -> Option<Self> {
        if headers.iter().any(|header| {
            [&header.name, &header.value]
                .iter()
                .any(|field| field.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)))
        }) {
            return None;
        }
        let method = headers
            .iter()
            .find(|header| header.name == ":method")?
            .value
            .clone();
        let target = headers
            .iter()
            .find(|header| header.name == ":path")?
            .value
            .clone();
        if method.bytes().any(|byte| byte.is_ascii_whitespace())
            || target.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return None;
        }
        let mut regular_headers: Vec<Header> = headers
            .iter()
            .filter(|header| !header.name.starts_with(':'))
            .cloned()
            .collect();
        if !regular_headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case("host"))
            && let Some(authority) = headers.iter().find(|header| header.name == ":authority")
        {
            regular_headers.push(Header::new("host", authority.value.clone()));
        }
        Some(Self {
            method,
            target,
            headers: regular_headers,
            body: Vec::new(),
        })
    }

    fn wire(&self) -> Vec<u8> {
        let mut raw = format!("{} {} HTTP/1.1\r\n", self.method, self.target);
        let authority = self
            .headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case("host"));
        if let Some(host) = authority {
            raw.push_str("Host: ");
            raw.push_str(&host.value);
            raw.push_str("\r\n");
        }
        for header in &self.headers {
            if matches!(
                header.name.to_ascii_lowercase().as_str(),
                "host" | "connection" | "content-length" | "transfer-encoding"
            ) {
                continue;
            }
            raw.push_str(&header.name);
            raw.push_str(": ");
            raw.push_str(&header.value);
            raw.push_str("\r\n");
        }
        let _ = write!(
            raw,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.body.len()
        );
        let mut bytes = raw.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

/// Serve HTTP/2 on a connection whose TLS ALPN was already negotiated as h2.
pub(super) async fn serve<S: Stream>(
    cx: Cx,
    mut io: S,
    record: &ConnHandle,
    client_hello: &ClientHelloFacts,
) {
    let mut preface = [0; CLIENT_PREFACE.len()];
    if io.read_exact(&mut preface).await.is_err() || preface != CLIENT_PREFACE {
        return;
    }

    let mut framed = Framed::new(io, FixtureFrameCodec);
    let mut connection = Connection::server(Settings {
        max_concurrent_streams: 32,
        max_header_list_size: u32::try_from(MAX_HEAD).expect("fixture head size fits u32"),
        ..Settings::default()
    });
    connection.queue_initial_settings();

    let mut requests = BTreeMap::new();
    let mut dispatches = BTreeMap::<u32, Dispatch<'_>>::new();
    while !cx.is_cancel_requested() && flush_frames(&mut framed, &mut connection).await.is_ok() {
        // A delayed fixture such as /interop/hold must not block /hello on a
        // different stream. Poll each active route alongside the frame reader.
        let event = poll_fn(|task| {
            for (&id, dispatch) in &mut dispatches {
                if let Poll::Ready(response) = dispatch.as_mut().poll(task) {
                    return Poll::Ready(Event::Response(id, response));
                }
            }
            Pin::new(&mut framed).poll_next(task).map(Event::Frame)
        })
        .await;
        match event {
            Event::Response(id, response) => {
                dispatches.remove(&id);
                if let Err(error) = send_response(&mut connection, id, response) {
                    connection.reset_stream(id, error.code);
                }
            }
            Event::Frame(Some(Ok(frame))) => match connection.process_frame(frame) {
                Ok(Some(ReceivedFrame::Reset { stream_id, .. })) => {
                    requests.remove(&stream_id);
                    dispatches.remove(&stream_id);
                }
                Ok(Some(event)) => {
                    if let Some((id, request)) =
                        receive_request(&mut connection, &mut requests, event)
                    {
                        dispatches.insert(
                            id,
                            Box::pin(dispatch_http1(&cx, request, record, client_hello)),
                        );
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = flush_frames(&mut framed, &mut connection).await;
                    return;
                }
            },
            Event::Frame(_) => return,
        }
    }
}

fn receive_request(
    connection: &mut Connection,
    requests: &mut BTreeMap<u32, RequestState>,
    event: ReceivedFrame,
) -> Option<(u32, RequestState)> {
    let (id, end_stream) = match event {
        ReceivedFrame::Headers {
            stream_id,
            headers,
            end_stream,
        } => {
            if let Entry::Vacant(entry) = requests.entry(stream_id) {
                let Some(request) = RequestState::from_headers(&headers) else {
                    connection.reset_stream(stream_id, ErrorCode::ProtocolError);
                    return None;
                };
                entry.insert(request);
            }
            (stream_id, end_stream)
        }
        ReceivedFrame::Data {
            stream_id,
            data,
            end_stream,
        } => {
            let request = requests.get_mut(&stream_id)?;
            if request.body.len().saturating_add(data.len()) > MAX_BODY {
                connection.reset_stream(stream_id, ErrorCode::EnhanceYourCalm);
                requests.remove(&stream_id);
                return None;
            }
            request.body.extend_from_slice(&data);
            (stream_id, end_stream)
        }
        _ => return None,
    };
    if end_stream {
        requests.remove(&id).map(|request| (id, request))
    } else {
        None
    }
}

fn send_response(
    connection: &mut Connection,
    id: u32,
    response: io::Result<Response>,
) -> Result<(), H2Error> {
    let (status, fields, body) =
        response.unwrap_or_else(|_| (502, Vec::new(), b"testbed route failed\n".to_vec()));
    let (status, fields, body) = if status == 101 {
        (
            501,
            Vec::new(),
            b"WebSocket is not available on the HTTP/2 testbed\n".to_vec(),
        )
    } else {
        (status, fields, body)
    };
    let mut headers = vec![Header::new(":status", status.to_string())];
    headers.extend(fields.into_iter().filter(|header| {
        !matches!(
            header.name.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "upgrade"
        )
    }));
    connection.send_headers(id, headers, body.is_empty())?;
    if !body.is_empty() {
        connection.send_data(id, Bytes::from(body), true)?;
    }
    Ok(())
}

async fn dispatch_http1(
    cx: &Cx,
    request: RequestState,
    record: &ConnHandle,
    client_hello: &ClientHelloFacts,
) -> io::Result<Response> {
    let mut conn =
        Conn::with_client_hello(cx.clone(), ResponseBuffer::default(), client_hello.clone());
    conn.buf = request.wire();
    serve_requests(&mut conn, record).await;
    if conn.io.exceeded {
        return Err(io::Error::other(
            "testbed response exceeds HTTP/2 fixture limit",
        ));
    }
    let response = &conn.io.wire;
    parse_http1_response(
        response
            .strip_prefix(b"HTTP/1.1 100 Continue\r\n\r\n")
            .unwrap_or(response),
    )
}

/// The shared route reads from `Conn::buf` and writes its reply here. Dropping a
/// reset stream drops the route and its buffer together.
#[derive(Default)]
struct ResponseBuffer {
    wire: Vec<u8>,
    exceeded: bool,
}

impl AsyncRead for ResponseBuffer {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ResponseBuffer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.len() > MAX_RESPONSE.saturating_sub(self.wire.len()) {
            self.exceeded = true;
            return Poll::Ready(Err(io::Error::other(
                "testbed response exceeds HTTP/2 fixture limit",
            )));
        }
        self.wire.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn parse_http1_response(raw: &[u8]) -> io::Result<Response> {
    let mut storage = [httparse::EMPTY_HEADER; super::MAX_HEADERS];
    let mut response = httparse::Response::new(&mut storage);
    let head_len = match response.parse(raw) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short response head",
            ));
        }
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    };
    let status = response.code.unwrap_or(502);
    let mut headers = response
        .headers
        .iter()
        .map(|header| {
            let value = std::str::from_utf8(header.value)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            Ok(Header::new(header.name.to_ascii_lowercase(), value.trim()))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let body = if headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding")
            && header.value.eq_ignore_ascii_case("chunked")
    }) {
        headers.retain(|header| !header.name.eq_ignore_ascii_case("transfer-encoding"));
        decode_chunked(&raw[head_len..])?
    } else {
        raw[head_len..].to_vec()
    };
    Ok((status, headers, body))
}

fn decode_chunked(mut input: &[u8]) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "short chunk size"))?;
        let size = std::str::from_utf8(&input[..line_end])
            .ok()
            .and_then(|line| line.split(';').next())
            .and_then(|size| usize::from_str_radix(size.trim(), 16).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        input = &input[line_end + 2..];
        if size == 0 {
            if input.starts_with(b"\r\n") {
                return Ok(body);
            }
            if !input.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short trailers",
                ));
            }
            return Ok(body);
        }
        if input.len() < size.saturating_add(2) || &input[size..size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short chunk data",
            ));
        }
        body.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

async fn flush_frames<T>(
    framed: &mut Framed<T, FixtureFrameCodec>,
    connection: &mut Connection,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin,
{
    while let Some(frame) = connection.next_frame() {
        framed
            .send(frame)
            .map_err(|error| io::Error::other(error.to_string()))?;
    }
    poll_fn(|task| framed.poll_flush(task)).await
}

#[cfg(test)]
mod tests {
    use asupersync::http::h2::FrameCodec;
    use asupersync::http::h2::frame::{PingFrame, SettingsFrame};
    use asupersync::io::{AsyncWriteExt as _, duplex};
    use asupersync::runtime::RuntimeBuilder;

    use super::super::Recorder;
    use super::*;

    fn replies(extension_first: bool, split: bool) -> Vec<Frame> {
        let extension = Frame::Unknown {
            frame_type: 0xf0,
            stream_id: 0,
            payload: Bytes::from_static(b"fixture"),
        };
        let settings = Frame::Settings(SettingsFrame::default());
        let frames = if extension_first {
            [extension, settings]
        } else {
            [settings, extension]
        };
        let mut wire = BytesMut::from(CLIENT_PREFACE);
        for frame in frames {
            frame.encode(&mut wire).expect("encode frame");
        }
        Frame::Ping(PingFrame::new(*b"test-png"))
            .encode(&mut wire)
            .expect("encode PING");

        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (mut client, server) = duplex(1024);
            let cx = Cx::current().expect("runtime context");
            let addr = ([127, 0, 0, 1], 0).into();
            let record = Recorder::new().open(addr, addr, true);
            let mut fixture =
                std::pin::pin!(serve(cx, server, &record, &ClientHelloFacts::Malformed));
            if split {
                // Poll the fixture before the second write so it sees a partial
                // SETTINGS or extension header in its first read.
                let (head, rest) = wire.split_at(CLIENT_PREFACE.len() + 5);
                client.write_all(head).await.expect("write partial header");
                poll_fn(|task| {
                    assert!(fixture.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                client
                    .write_all(rest)
                    .await
                    .expect("write remaining frames");
            } else {
                client
                    .write_all(&wire)
                    .await
                    .expect("write coalesced frames");
            }
            client.shutdown().await.expect("close input");
            fixture.await;

            let mut wire = Vec::new();
            client
                .read_to_end(&mut wire)
                .await
                .expect("read fixture output");
            let mut wire = BytesMut::from(wire.as_slice());
            let mut codec = FrameCodec::new();
            let mut replies = Vec::new();
            while let Some(frame) = codec.decode_eof(&mut wire).expect("decode fixture output") {
                replies.push(frame);
            }
            replies
        })
    }

    #[test]
    fn extension_before_initial_settings_is_rejected() {
        for split in [false, true] {
            let answers = replies(true, split);
            assert!(
                matches!(answers.as_slice(), [Frame::Settings(settings)] if !settings.ack),
                "split={split}: fixture acknowledged an invalid preface: {answers:?}"
            );
        }
    }

    #[test]
    fn extension_after_initial_settings_is_ignored() {
        for split in [false, true] {
            let answers = replies(false, split);
            assert!(
                matches!(answers.as_slice(), [Frame::Settings(server), Frame::Settings(settings), Frame::Ping(ping)]
                    if !server.ack && settings.ack && ping.ack && &ping.opaque_data == b"test-png"),
                "split={split}: fixture failed to continue after extension: {answers:?}"
            );
        }
    }

    #[test]
    fn extension_length_is_bounded_before_buffering_payload() {
        let mut input = BytesMut::new();
        FrameHeader {
            length: DEFAULT_MAX_FRAME_SIZE + 1,
            frame_type: 0xf0,
            flags: 0,
            stream_id: 0,
        }
        .write(&mut input);
        let error = FixtureFrameCodec
            .decode(&mut input)
            .expect_err("oversized frame");
        assert_eq!(error.code, ErrorCode::FrameSizeError);
    }
}
