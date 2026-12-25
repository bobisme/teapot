//! bn-2f35r: what one connection stores and the connection credit its peer
//! still has stay within one bound, whatever the consumers do. The peer here
//! sends as much as the windows it was given allow, a frame per open stream in
//! turn.

use std::io;
use std::pin::Pin;
use std::task::{Context, Waker};

use asupersync::http::h2::Frame;
use asupersync::http::h2::frame::{
    ContinuationFrame, DataFrame, HeadersFrame, PingFrame, RstStreamFrame, SettingsFrame,
    WindowUpdateFrame,
};
use asupersync::io::ReadBuf;
use asupersync::runtime::TaskHandle;
use asupersync::time::sleep;

use super::super::driver::{RACE_BOUND, RECEIVE_BOUND};
use super::start_tests::{Admissions, noon};
use super::*;

const MIB: u64 = 1024 * 1024;
/// Chrome's stream window.
const BROWSER_WINDOW: u32 = 6 * 1024 * 1024;
const FRAME: u64 = 16 * 1024;

#[derive(Default)]
struct Sending {
    left: u64,
    window: u64,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Control {
    #[default]
    AtOnce,
    /// When it cannot send any more DATA.
    WhenBlocked,
    /// Not before its responses have used up their windows.
    WhenDone,
    Never,
}

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a scripted server"
)]
struct Peer {
    input: VecDeque<u8>,
    received: Vec<u8>,
    /// The length of each response body.
    body: u64,
    streams: BTreeMap<u32, Sending>,
    /// The stream that sent last.
    last: u32,
    initial_window: u64,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` of teapot.
    header_list: Option<u32>,
    connection_window: u64,
    sent: u64,
    /// Streams with nothing to say for now.
    quiet: Vec<u32>,
    /// Ends each body with a reset.
    resets: bool,
    /// Sends the stream with the lowest number first, not each in turn.
    prefers_first: bool,
    /// Sends without regard to the connection window.
    greedy: bool,
    /// When it answers a PING and gives credit for request DATA.
    control: Control,
    /// Answers no request.
    silent: bool,
    /// Never answers a PING.
    ignores_ping: bool,
    /// Those answers, until then.
    later: Vec<Frame>,
    goaway: Option<u32>,
    reader: Option<Waker>,
    /// Takes nothing that teapot writes; and who waits for that.
    deaf: bool,
    unheard: Option<Waker>,
}

#[derive(Clone)]
struct Wire(Arc<Mutex<Peer>>);

impl Wire {
    fn new(body: u64, greedy: bool) -> Self {
        let mut peer = Peer {
            body,
            greedy,
            initial_window: 65_535,
            connection_window: 65_535,
            ..Peer::default()
        };
        for settings in [SettingsFrame::new(Vec::new()), SettingsFrame::ack()] {
            peer.queue(&Frame::Settings(settings));
        }
        Self(Arc::new(Mutex::new(peer)))
    }

    fn sent(&self) -> u64 {
        locked(&self.0).sent
    }

    /// What teapot can hold at most: all that was sent and not `consumed`,
    /// and all that the peer may still send.
    fn exposure(&self, consumed: u64) -> u64 {
        let peer = locked(&self.0);
        peer.sent - consumed + peer.connection_window
    }
}

impl Peer {
    fn queue(&mut self, frame: &Frame) {
        let raw = crate::h2::raw::encode(frame).expect("frame");
        self.input.extend(raw.bytes().iter());
    }

    fn take_frame(&mut self) -> bool {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if self.received.starts_with(PREFACE) {
            self.received.drain(..PREFACE.len());
        }
        let Some(head) = self.received.get(..9) else {
            return false;
        };
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        if self.received.len() < 9 + len {
            return false;
        }
        let payload: Vec<u8> = self.received.drain(..9 + len).skip(9).collect();
        let word = |at: usize| u32::from_be_bytes(payload[at..at + 4].try_into().expect("word"));
        match kind {
            0 if len > 0 => {
                let len = u32::try_from(len).expect("length");
                for id in [0, id] {
                    self.later
                        .push(Frame::WindowUpdate(WindowUpdateFrame::new(id, len)));
                }
            }
            6 if flags & 1 == 0 && !self.ignores_ping => {
                let data = payload.as_slice().try_into().expect("eight bytes");
                self.later.push(Frame::Ping(PingFrame::ack(data)));
            }
            1 if self.silent => {}
            // HEADERS: answered with `:status: 200`.
            1 => {
                let stream = id.to_be_bytes();
                self.input.extend([0, 0, 1, 1, 4]);
                self.input.extend(stream);
                self.input.push_back(0x88);
                let sending = Sending {
                    left: self.body,
                    window: self.initial_window,
                };
                self.streams.insert(id, sending);
            }
            3 => drop(self.streams.remove(&id)),
            4 if flags & 1 == 0 => {
                for at in (0..len).step_by(6) {
                    if payload[at..at + 2] == [0, 4] {
                        self.initial_window = u64::from(word(at + 2));
                    }
                    if payload[at..at + 2] == [0, 6] {
                        self.header_list = Some(word(at + 2));
                    }
                }
            }
            7 => self.goaway = Some(word(4)),
            8 if id == 0 => self.connection_window += u64::from(word(0)),
            8 => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.window += u64::from(word(0));
                }
            }
            _ => {}
        }
        if self.control == Control::AtOnce {
            self.answer();
        }
        true
    }

    fn answer(&mut self) {
        for frame in std::mem::take(&mut self.later) {
            self.queue(&frame);
        }
    }

    /// Queues the next DATA frame the windows allow.
    fn send_data(&mut self) {
        let room = if self.greedy {
            FRAME
        } else {
            self.connection_window
        };
        let ready = |(_, stream): &(&u32, &mut Sending)| stream.left > 0 && stream.window > 0;
        let last = if self.prefers_first { 0 } else { self.last };
        let quiet = &self.quiet;
        let next = self
            .streams
            .iter_mut()
            .filter(ready)
            .filter(|(id, _)| !quiet.contains(id))
            .min_by_key(|(id, _)| (**id <= last, **id));
        let Some((&id, stream)) = next else { return };
        let len = FRAME.min(room).min(stream.window).min(stream.left);
        if len == 0 {
            return;
        }
        stream.left -= len;
        stream.window -= len;
        let end = stream.left == 0;
        self.last = id;
        self.connection_window = self.connection_window.saturating_sub(len);
        self.sent += len;
        let bytes = Bytes::from(vec![b'x'; usize::try_from(len).expect("length")]);
        self.queue(&Frame::Data(DataFrame::new(id, bytes, end && !self.resets)));
        if end && self.resets {
            let reset = RstStreamFrame::new(id, ErrorCode::InternalError);
            self.queue(&Frame::RstStream(reset));
        }
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut peer = locked(&self.0);
        if peer.input.is_empty() {
            peer.send_data();
        }
        let answers = match peer.control {
            Control::AtOnce | Control::WhenBlocked => true,
            Control::WhenDone => peer.streams.values().all(|stream| stream.window == 0),
            Control::Never => false,
        };
        if peer.input.is_empty() && answers {
            peer.answer();
        }
        if peer.input.is_empty() {
            peer.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.remaining().min(peer.input.len());
        let bytes: Vec<u8> = peer.input.drain(..n).collect();
        drop(peer);
        buf.put_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut peer = locked(&self.0);
        if peer.deaf {
            peer.unheard = Some(cx.waker().clone());
            return Poll::Pending;
        }
        peer.received.extend_from_slice(bytes);
        while peer.take_frame() {}
        if let Some(reader) = peer.reader.take() {
            reader.wake();
        }
        drop(peer);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Rig {
    wire: Wire,
    conn: Connection,
    admissions: Admissions,
}

impl Rig {
    /// Opens a stream and takes its response head.
    async fn open(&self, cx: &Cx) -> ResponseStream {
        let (request, auth) = self.admissions.request(cx, "/x").await;
        let mut stream = self
            .conn
            .open(cx, request, auth, Duration::from_secs(5), None)
            .await
            .expect("open");
        assert!(matches!(stream.next(cx).await, ResponseEvent::Head(..)));
        stream
    }

    async fn open_many(&self, cx: &Cx, count: usize) -> Vec<ResponseStream> {
        let mut streams = Vec::new();
        for _ in 0..count {
            streams.push(self.open(cx).await);
        }
        streams
    }
}

fn run<F, Fut>(window: u32, body: u64, greedy: bool, test: F)
where
    F: FnOnce(Cx, Rig) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = teapot_lab::driver::Lab::new("h2-memory").workers(2);
    lab.run(7, move |cx| async move {
        let admissions = Admissions::new(dir.path());
        let limits = Limits {
            initial_window_bytes: window,
            ..Limits::default()
        };
        let wire = Wire::new(body, greedy);
        let idle = Duration::from_secs(100);
        let conn = Connection::spawn(&cx, wire.clone(), limits, noon(), idle).expect("owner");
        let rig = Rig {
            wire,
            conn,
            admissions,
        };
        test(cx, rig).await;
    });
}

/// Time for everything that can move without a consumer to move.
async fn settle(cx: &Cx) {
    sleep(cx.now(), Duration::from_millis(50)).await;
}

/// The next event, if it comes within `seconds`.
async fn within(cx: &Cx, stream: &mut ResponseStream, seconds: u64) -> Option<ResponseEvent> {
    let limit = Duration::from_secs(seconds);
    asupersync::time::timeout(cx.now(), limit, stream.next(cx))
        .await
        .ok()
}

/// Reads what came until the end, which must say that the response gave way.
async fn gave_way(cx: &Cx, stream: &mut ResponseStream) -> bool {
    loop {
        match within(cx, stream, 1).await {
            Some(ResponseEvent::Data(_)) => {}
            Some(ResponseEvent::End(Err(Failure::SlowClient))) => return true,
            _ => return false,
        }
    }
}

/// Reads a response to its end.
async fn read(cx: &Cx, stream: &mut ResponseStream) -> u64 {
    let mut bytes = 0;
    loop {
        match stream.next(cx).await {
            ResponseEvent::Data(data) => {
                assert!(data.len() <= 64 * 1024, "a piece of {}", data.len());
                bytes += data.len() as u64;
            }
            ResponseEvent::End(Ok(_)) => return bytes,
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_hundred_unread_streams_with_a_browsers_windows_stay_within_the_bound() {
    let body = u64::from(BROWSER_WINDOW);
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        let mut streams = rig.open_many(&cx, 100).await;
        settle(&cx).await;
        let (sent, exposure) = (rig.wire.sent(), rig.wire.exposure(0));
        assert!(exposure <= RECEIVE_BOUND, "{exposure}");
        assert!(sent > RECEIVE_BOUND - FRAME, "the bound is used: {sent}");

        // What a consumer took makes room for as much, and for no more.
        let mut consumed = 0;
        for _ in 0..10 {
            let ResponseEvent::Data(data) = streams[0].next(&cx).await else {
                panic!("DATA");
            };
            settle(&cx).await;
            assert!(rig.wire.exposure(consumed) <= RECEIVE_BOUND);
            // Until it asks for the next piece it still works on this one.
            assert_eq!(rig.wire.sent(), sent + consumed);
            consumed += data.len() as u64;
        }

        // Consumers that leave free what was kept for them.
        let mut last = streams.pop().expect("a stream");
        drop(streams);
        assert_eq!(read(&cx, &mut last).await, body);
        settle(&cx).await;
        assert_eq!(rig.conn.retired.memory.stored.load(Ordering::Acquire), 0);
        assert!(rig.conn.accepts_streams());
    });
}

#[test]
fn responses_that_ended_unread_count_too() {
    let body = 300 * 1024;
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        // More than the bound, in streams the peer has finished with.
        let mut streams = rig.open_many(&cx, 90).await;
        settle(&cx).await;
        let exposure = rig.wire.exposure(0);
        assert!(exposure <= RECEIVE_BOUND, "{exposure}");
        assert!(rig.wire.sent() < 90 * body);
        for stream in &mut streams {
            assert_eq!(read(&cx, stream).await, body);
        }
        assert_eq!(rig.wire.sent(), 90 * body);
    });
}

#[test]
fn unread_streams_with_the_default_windows_do_not_stop_the_others() {
    let window = Limits::default().initial_window_bytes;
    run(window, 4 * MIB, false, move |cx, rig| async move {
        let mut streams = rig.open_many(&cx, 100).await;
        settle(&cx).await;
        // Each has all that its own window allows.
        assert_eq!(rig.wire.sent(), 100 * u64::from(window));
        let mut last = streams.pop().expect("a stream");
        assert_eq!(read(&cx, &mut last).await, 4 * MIB);
        assert!(rig.wire.exposure(4 * MIB) <= RECEIVE_BOUND);
    });
}

#[test]
fn responses_held_after_their_whole_body_was_read_do_not_stop_the_others() {
    let body = 5 * MIB;
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        // Intercept and body hooks read the body first, then hold: together
        // these are more than the bound. Each has its own reader, as each
        // exchange does.
        let mut readers = Vec::new();
        for mut stream in rig.open_many(&cx, 8).await {
            let reader = move |cx: Cx| async move { (read(&cx, &mut stream).await, stream) };
            readers.push(cx.spawn(reader).expect("spawn"));
        }
        let mut held = Vec::new();
        for mut reader in readers {
            let (bytes, stream) = reader.join(&cx).await.expect("reader");
            assert_eq!(bytes, body);
            held.push(stream);
        }
        for _ in 0..8 {
            let mut other = rig.open(&cx).await;
            assert_eq!(read(&cx, &mut other).await, body);
        }
        drop(held);
    });
}

#[test]
fn a_window_above_the_bound_is_the_bound() {
    let window = 20 * 1024 * 1024;
    let bound = u64::from(window);
    run(window, 30 * MIB, false, move |cx, rig| async move {
        let mut streams = rig.open_many(&cx, 3).await;
        settle(&cx).await;
        let exposure = rig.wire.exposure(0);
        assert!(exposure <= bound, "{exposure}");
        assert!(rig.wire.sent() > bound - FRAME);
        let mut last = streams.pop().expect("a stream");
        drop(streams);
        assert_eq!(read(&cx, &mut last).await, 30 * MIB);
    });
}

#[test]
fn a_peer_that_sends_past_the_held_back_credit_loses_the_connection() {
    let body = u64::from(BROWSER_WINDOW);
    run(BROWSER_WINDOW, body, true, move |cx, rig| async move {
        // The connection ends while the third stream sends, so not all open.
        let mut streams = Vec::new();
        while rig.conn.accepts_streams() {
            assert!(streams.len() < 20, "still open");
            let (request, auth) = rig.admissions.request(&cx, "/x").await;
            let limit = Duration::from_secs(5);
            streams.extend(rig.conn.open(&cx, request, auth, limit, None).await.ok());
            settle(&cx).await;
        }
        assert_eq!(locked(&rig.wire.0).goaway, Some(3), "FLOW_CONTROL_ERROR");
        let stored = rig.conn.retired.memory.stored.load(Ordering::Acquire) as u64;
        assert!(stored <= RECEIVE_BOUND, "{stored}");
        let end = loop {
            match streams.last_mut().expect("a stream").next(&cx).await {
                ResponseEvent::Head(..) | ResponseEvent::Data(_) => {}
                end => break end,
            }
        };
        assert!(matches!(end, ResponseEvent::End(Err(_))), "{end:?}");
    });
}

#[test]
fn a_paused_response_gives_way_to_one_that_was_starved_for_ten_seconds() {
    let body = 10 * MIB;
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        // 6, 6 and 4 MiB, opened in this order.
        let mut paused = Vec::new();
        for _ in 0..3 {
            paused.push(rig.open(&cx).await);
            sleep(cx.now(), Duration::from_secs(1)).await;
        }
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 9).await.is_none(), "not yet");
        let why = waiting.starved(cx.now()).expect("starved");
        assert!(why.ends_with("gives that connection"), "{why}");
        assert!(matches!(
            within(&cx, &mut waiting, 2).await,
            Some(ResponseEvent::Data(_))
        ));
        assert_eq!(waiting.starved(cx.now()), None);
        paused[0].gave_way().await;
        assert!(gave_way(&cx, &mut paused[0]).await, "read longest ago");
        read(&cx, &mut waiting).await;
        for other in &mut paused[1..] {
            read(&cx, other).await;
        }
        assert!(rig.conn.accepts_streams());
        settle(&cx).await;
        assert_eq!(rig.conn.retired.memory.stored.load(Ordering::Acquire), 0);
    });
}

#[test]
fn a_response_read_too_slowly_gives_way() {
    let body = u64::from(BROWSER_WINDOW);
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        let mut slow = rig.open_many(&cx, 3).await;
        settle(&cx).await;
        let mut waiting = rig.open(&cx).await;
        let reader = cx
            .spawn(move |cx: Cx| async move { read(&cx, &mut waiting).await })
            .expect("spawn");
        // A piece of 64 KiB every 12 s, so no limit on one write ends it.
        let mut ended = 0;
        for _ in 0..4 {
            for stream in &mut slow {
                let event = stream.next(&cx).await;
                ended += u32::from(matches!(
                    event,
                    ResponseEvent::End(Err(Failure::SlowClient))
                ));
            }
            sleep(cx.now(), Duration::from_secs(12)).await;
            if ended > 0 {
                break;
            }
        }
        assert_eq!(ended, 1, "one was enough");
        let mut reader = reader;
        assert_eq!(reader.join(&cx).await.expect("reader"), body);
    });
}

#[test]
fn paused_responses_that_nobody_waits_for_are_kept() {
    let body = 10 * MIB;
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        // One, and then enough to fill the bound.
        for count in [1, 3] {
            let mut paused = rig.open_many(&cx, count).await;
            sleep(cx.now(), Duration::from_secs(600)).await;
            for stream in &mut paused {
                assert!(matches!(
                    within(&cx, stream, 1).await,
                    Some(ResponseEvent::Data(_))
                ));
            }
            drop(paused.split_off(1));
            // The piece taken above is not in the count.
            let rest = read(&cx, &mut paused[0]).await;
            assert_eq!(rest, body - 64 * 1024);
        }
    });
}

#[test]
fn nothing_ends_while_the_server_could_have_sent() {
    let body = u64::from(BROWSER_WINDOW);
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        // 12 of the 16 MiB are taken; the server has credit and says nothing.
        let mut paused = rig.open_many(&cx, 2).await;
        locked(&rig.wire.0).quiet = vec![5];
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 600).await.is_none());
        assert_eq!(waiting.starved(cx.now()), None);
        let credit = locked(&rig.wire.0).connection_window;
        assert!(credit >= FRAME, "{credit}");
        for stream in &mut paused {
            assert_eq!(read(&cx, stream).await, body);
        }
    });
}

#[test]
fn a_response_that_came_whole_is_ended_only_if_no_other_frees_enough() {
    run(BROWSER_WINDOW, 6 * MIB, false, move |cx, rig| async move {
        // Two came whole, with more unread bytes than the one still coming.
        let mut whole = rig.open_many(&cx, 1).await;
        settle(&cx).await;
        whole.push(rig.open(&cx).await);
        settle(&cx).await;
        locked(&rig.wire.0).body = 20 * MIB;
        let mut running = rig.open(&cx).await;
        settle(&cx).await;
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 11).await.is_some());
        assert!(gave_way(&cx, &mut running).await);
        drop((running, waiting));

        // Now three that came whole fill the bound.
        locked(&rig.wire.0).body = 4 * MIB;
        let mut last = rig.open(&cx).await;
        settle(&cx).await;
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 11).await.is_some());
        assert!(gave_way(&cx, &mut whole[0]).await);
        assert_eq!(read(&cx, &mut whole[1]).await, 6 * MIB);
        assert_eq!(read(&cx, &mut last).await, 4 * MIB);
    });
}

#[test]
fn unread_responses_that_the_server_reset_give_way_too() {
    run(BROWSER_WINDOW, 4 * MIB, false, move |cx, rig| async move {
        locked(&rig.wire.0).resets = true;
        let mut unread = rig.open_many(&cx, 4).await;
        settle(&cx).await;
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 9).await.is_none());
        assert!(within(&cx, &mut waiting, 2).await.is_some());
        let mut cut = 0;
        for stream in &mut unread {
            cut += u32::from(gave_way(&cx, stream).await);
        }
        assert_eq!(cut, 1);
    });
}

/// Takes a piece every five seconds, `pieces` times; whether it was ended.
fn reads_slowly(cx: &Cx, mut stream: ResponseStream, pieces: u32) -> TaskHandle<bool> {
    cx.spawn(move |cx: Cx| async move {
        for _ in 0..pieces {
            if matches!(stream.next(&cx).await, ResponseEvent::End(_)) {
                return true;
            }
            sleep(cx.now(), Duration::from_secs(5)).await;
        }
        false
    })
    .expect("spawn")
}

/// Before, the slow streams got every byte that came free, for ever.
#[test]
fn a_server_that_prefers_slow_streams_does_not_starve_another() {
    run(
        BROWSER_WINDOW,
        100 * MIB,
        false,
        move |cx, rig| async move {
            locked(&rig.wire.0).prefers_first = true;
            let streams = rig.open_many(&cx, 3).await;
            settle(&cx).await;
            locked(&rig.wire.0).body = MIB;
            let mut waiting = rig.open(&cx).await;
            let start = cx.now();
            let slow: Vec<_> = streams
                .into_iter()
                .map(|stream| reads_slowly(&cx, stream, 60))
                .collect();
            let Some(ResponseEvent::Data(first)) = within(&cx, &mut waiting, 100).await else {
                panic!("starved");
            };
            let waited = (cx.now().as_nanos() - start.as_nanos()) / 1_000_000_000;
            eprintln!("first DATA after {waited} s");
            // The slow streams had 2 MiB of their windows left and free 192 KiB
            // every 5 s.
            assert!(waited <= 60, "{waited}");
            let rest = read(&cx, &mut waiting).await;
            assert_eq!(first.len() as u64 + rest, MIB);
            for mut stream in slow {
                assert!(!stream.join(&cx).await.expect("reader"), "ended");
            }
        },
    );
}

#[test]
fn a_quiet_stream_next_to_a_slow_steady_download_ends_neither() {
    // One download fills this bound alone.
    let window = 20 * 1024 * 1024;
    run(window, 100 * MIB, false, move |cx, rig| async move {
        locked(&rig.wire.0).quiet = vec![3];
        let slow = rig.open(&cx).await;
        settle(&cx).await;
        let mut quiet = rig.open(&cx).await;
        let mut slow = reads_slowly(&cx, slow, 60);
        assert!(within(&cx, &mut quiet, 290).await.is_none());
        // The server has something to say at last.
        locked(&rig.wire.0).quiet.clear();
        let event = within(&cx, &mut quiet, 10).await;
        assert!(matches!(event, Some(ResponseEvent::Data(_))), "{event:?}");
        assert!(!slow.join(&cx).await.expect("reader"), "ended");
    });
}

#[test]
fn a_stream_kept_to_its_share_gets_its_whole_window_back() {
    let body = 100 * MIB;
    run(BROWSER_WINDOW, body, false, move |cx, rig| async move {
        // Two unread ones hold 12 of the 16 MiB.
        let mut streams = rig.open_many(&cx, 3).await;
        settle(&cx).await;
        // One reads all it can while the bound holds credit back.
        let mut got = 0;
        while let Some(ResponseEvent::Data(data)) = within(&cx, &mut streams[0], 1).await {
            got += data.len() as u64;
            if got > 40 * MIB {
                break;
            }
        }
        assert!(got > 40 * MIB, "stuck after {got}");
        drop(streams.split_off(1));
        settle(&cx).await;
        let held = streams[0].inbox.held.load(Ordering::Acquire) as u64;
        assert!(held >= u64::from(BROWSER_WINDOW), "{held}");
        got += read(&cx, &mut streams[0]).await;
        assert_eq!(got, body);
    });
}

/// After the credit is back the server answers for its silence, and for no more
/// of it than that.
#[test]
fn a_response_is_starved_no_longer_than_the_bound_holds_credit_back() {
    run(BROWSER_WINDOW, 10 * MIB, false, move |cx, rig| async move {
        let paused = rig.open_many(&cx, 3).await;
        settle(&cx).await;
        locked(&rig.wire.0).quiet = vec![7];
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 5).await.is_none());
        let why = waiting.starved(cx.now()).expect("starved");
        assert!(why.ends_with("gives that connection"), "{why}");
        // The others go away, and there is credit for all of the bound.
        drop(paused);
        for (wait, since) in [(1, "1 s ago"), (40, "41 s ago")] {
            assert!(within(&cx, &mut waiting, wait).await.is_none());
            let why = waiting.starved(cx.now()).expect("it was starved");
            let ending = format!("until {since}, and the server sent nothing since then");
            assert!(why.ends_with(&ending), "{why}");
        }
        locked(&rig.wire.0).quiet.clear();
        rig.open(&cx).await;
        let event = within(&cx, &mut waiting, 1).await;
        assert!(matches!(event, Some(ResponseEvent::Data(_))), "{event:?}");
        assert_eq!(waiting.starved(cx.now()), None);
    });
}

/// The same when the way out gives the credit and nothing wakes the owner after.
#[test]
fn the_way_out_ends_the_starving() {
    run(BROWSER_WINDOW, 10 * MIB, false, move |cx, rig| async move {
        let _paused = rig.open_many(&cx, 3).await;
        settle(&cx).await;
        locked(&rig.wire.0).quiet = vec![1, 3, 5, 7];
        let mut waiting = rig.open(&cx).await;
        assert!(within(&cx, &mut waiting, 14).await.is_none());
        let why = waiting.starved(cx.now()).expect("it was starved");
        assert!(why.contains("until 4 s ago"), "{why}");
    });
}

/// A race of `count` requests, the last with a body that needs more credit than
/// a stream begins with. Gives the outcome and how long it took.
async fn race(cx: &Cx, rig: &Rig, count: usize) -> (Result<RaceRelease, Failure>, Duration) {
    let mut requests = Vec::new();
    for _ in 0..count {
        requests.push(rig.admissions.request(cx, "/x").await);
    }
    requests[count - 1].0.body = Bytes::from(vec![b'u'; 100_000]);
    let ticket = rig.admissions.race_ticket();
    let start = cx.now();
    let limit = Duration::from_secs(30);
    let result = rig.conn.race(cx, requests, Arc::new(ticket), limit).await;
    let took = Duration::from_nanos(cx.now().as_nanos() - start.as_nanos());
    (result, took)
}

/// All of the race was released, and every response is read to its end.
async fn released(cx: &Cx, race: Result<RaceRelease, Failure>, count: usize, body: u64) {
    let race = race.expect("released");
    assert_eq!(race.released_streams, count, "{:?}", race.reason);
    let mut readers = Vec::new();
    for mut stream in race.streams {
        assert!(matches!(stream.next(cx).await, ResponseEvent::Head(..)));
        let reader = cx.spawn(move |cx: Cx| async move { read(&cx, &mut stream).await });
        readers.push(reader.expect("spawn"));
    }
    assert_eq!(readers.len(), count);
    for mut reader in readers {
        assert_eq!(reader.join(cx).await.expect("reader"), body);
    }
}

/// cr-lqexq3: a server that gives upload credit only when its responses are out.
/// Three of them are more than the bound of other connections; ten just fit.
#[test]
fn a_race_has_room_for_all_its_early_responses() {
    for count in [3, 10] {
        run(BROWSER_WINDOW, 7 * MIB, false, move |cx, rig| async move {
            locked(&rig.wire.0).control = Control::WhenDone;
            let (result, _) = race(&cx, &rig, count).await;
            assert_eq!(rig.wire.sent(), 6 * MIB * count as u64);
            assert!(rig.wire.sent() > RECEIVE_BOUND);
            assert!(!rig.conn.accepts_streams(), "only for this race");
            released(&cx, result, count, 7 * MIB).await;
        });
    }
}

/// A race that waits with all windows used up is not one that is held back: it
/// has its whole deadline.
#[test]
fn a_race_whose_early_responses_just_fit_is_not_ended_early() {
    run(BROWSER_WINDOW, 7 * MIB, false, move |cx, rig| async move {
        locked(&rig.wire.0).control = Control::Never;
        let (result, took) = race(&cx, &rig, 3).await;
        assert!(matches!(result, Err(Failure::Withheld(_))));
        assert_eq!(rig.wire.sent(), 18 * MIB);
        assert!(took >= Duration::from_secs(30), "{took:?}");
        assert!(!rig.conn.accepts_streams(), "retired all the same");
    });
}

/// More than a race may take: it goes on if the server does.
#[test]
fn a_race_goes_on_after_early_responses_filled_the_bound() {
    run(BROWSER_WINDOW, 7 * MIB, false, move |cx, rig| async move {
        locked(&rig.wire.0).control = Control::WhenBlocked;
        let (result, _) = race(&cx, &rig, 11).await;
        let sent = rig.wire.sent();
        assert!(sent > RACE_BOUND - FRAME && sent <= RACE_BOUND, "{sent}");
        released(&cx, result, 11, 7 * MIB).await;
    });
}

/// One that waits until its responses are out would wait for ever: the race ends
/// soon, and says why.
#[test]
fn a_race_whose_early_responses_fill_the_bound_says_so() {
    run(BROWSER_WINDOW, 7 * MIB, false, move |cx, rig| async move {
        locked(&rig.wire.0).control = Control::WhenDone;
        let (result, took) = race(&cx, &rig, 11).await;
        let Err(Failure::Withheld(why)) = result else {
            panic!("released");
        };
        assert_eq!(why, RACE_FILLED);
        assert!(why.contains("h2-initial-window-bytes"));
        assert!(rig.wire.exposure(0) <= RACE_BOUND);
        assert!(took <= Duration::from_secs(2), "{took:?}");
        assert!(!rig.conn.accepts_streams());
    });
}

/// Nobody can tell why a PING has no answer, so a full bound is named beside it,
/// and only then.
#[test]
fn an_unanswered_ping_is_the_reason_and_a_full_bound_is_named_too() {
    for (count, full) in [(3, false), (11, true)] {
        run(BROWSER_WINDOW, 7 * MIB, false, move |cx, rig| async move {
            locked(&rig.wire.0).control = Control::WhenBlocked;
            locked(&rig.wire.0).ignores_ping = true;
            let (result, _) = race(&cx, &rig, count).await;
            let Err(Failure::Withheld(why)) = result else {
                panic!("released");
            };
            let plain = "peer did not acknowledge the race readiness barrier within 1000 ms";
            let named = if full { RACE_FILLED_THEN } else { "" };
            assert_eq!(why, format!("{plain}{named}"));
        });
    }
}

/// With the default window the largest race stays far below the bound of any
/// connection.
#[test]
fn the_largest_race_with_the_default_window_does_not_fill_the_bound() {
    let window = Limits::default().initial_window_bytes;
    let most = crate::race::MAX_RACE as u64 * u64::from(window);
    assert_eq!(most, 6_553_500);
    assert!(most < RECEIVE_BOUND);
    run(window, 6 * MIB, false, move |cx, rig| async move {
        locked(&rig.wire.0).control = Control::WhenBlocked;
        let (result, _) = race(&cx, &rig, 3).await;
        released(&cx, result, 3, 6 * MIB).await;
    });
}

/// Text whose Huffman code is as long as valid text can have: `n` times U+028D.
/// The frames of it are three times as large as the text.
fn long_code(n: u32) -> Vec<u8> {
    let (code, bits) = ((0x07ff_ffde_u64 << 24) | 0x00ff_ffeb, 51);
    let mut out = vec![0xff];
    let mut rest = (n * bits).div_ceil(8) - 0x7f;
    while rest >= 0x80 {
        out.push(rest.to_le_bytes()[0] | 0x80);
        rest >>= 7;
    }
    out.push(rest.to_le_bytes()[0]);
    let (mut waiting, mut count) = (0_u64, 0);
    for _ in 0..n {
        waiting = waiting << bits | code;
        count += bits;
        while count >= 8 {
            count -= 8;
            out.push((waiting >> count).to_le_bytes()[0]);
            waiting &= (1 << count) - 1;
        }
    }
    if count > 0 {
        out.push((waiting << (8 - count)).to_le_bytes()[0] | 0xff >> count);
    }
    out
}

/// A header block near the limit of 64 KiB, of large fields or of tiny ones. Either
/// takes far more memory than its text or its frames.
fn large_section(status: [u8; 3], tiny: bool) -> Vec<u8> {
    let mut block = vec![0x08, 3];
    block.extend(status);
    if tiny {
        block.extend([0x00, 1, b'x', 0].repeat(1980));
    } else {
        for n in [10_259, 7040, 4825, 3300, 2260, 1545, 1053] {
            block.extend([0x00, 1, b'x']);
            block.extend(long_code(n));
        }
    }
    block
}

/// The server sends a header block.
fn send_section(wire: &Wire, id: u32, block: &[u8], end: bool) {
    let mut parts = block.chunks(16_000).peekable();
    let first = Bytes::copy_from_slice(parts.next().expect("a part"));
    let mut peer = locked(&wire.0);
    let head = HeadersFrame::new(id, first, end, parts.peek().is_none());
    peer.queue(&Frame::Headers(head));
    while let Some(part) = parts.next() {
        peer.queue(&Frame::Continuation(ContinuationFrame {
            stream_id: id,
            header_block: Bytes::copy_from_slice(part),
            end_headers: parts.peek().is_none(),
        }));
    }
    let reader = peer.reader.take();
    drop(peer);
    if let Some(reader) = reader {
        reader.wake();
    }
}

impl Rig {
    /// Streams that the server has not answered and that nobody reads.
    async fn unanswered(&self, cx: &Cx, count: usize) -> Vec<ResponseStream> {
        locked(&self.wire.0).silent = true;
        let mut streams = Vec::new();
        for _ in 0..count {
            let (request, auth) = self.admissions.request(cx, "/x").await;
            let limit = Duration::from_secs(5);
            let stream = self.conn.open(cx, request, auth, limit, None).await;
            streams.push(stream.expect("open"));
        }
        streams
    }

    fn sections(&self) -> usize {
        self.conn.retired.memory.sections.load(Ordering::Acquire)
    }
}

/// bn-2fg17: a hostile server held 400 MiB here, 16 of these for each stream.
#[test]
fn informational_responses_that_nobody_reads_are_bounded() {
    for tiny in [false, true] {
        run(65_535, 0, false, move |cx, rig| async move {
            let mut streams = rig.unanswered(&cx, 100).await;
            let block = large_section(*b"103", tiny);
            for stream in &streams {
                for _ in 0..3 {
                    send_section(&rig.wire, stream.id(), &block, false);
                }
                settle(&cx).await;
                assert!(rig.sections() <= INTERIM_BOUND, "{}", rig.sections());
            }
            assert!(rig.sections() > INTERIM_BOUND / 2, "some are kept");
            assert!(!streams[0].take_interim_dropped());
            assert!(streams[99].take_interim_dropped());

            // The responses themselves come, the last one's too.
            for at in [0, 99] {
                let id = streams[at].id();
                send_section(&rig.wire, id, &[0x88], true);
                let mut interims = 0;
                loop {
                    match within(&cx, &mut streams[at], 1).await.expect("an event") {
                        ResponseEvent::Interim(_) => interims += 1,
                        ResponseEvent::Head(..) => {}
                        ResponseEvent::End(end) => break assert!(end.is_ok()),
                        ResponseEvent::Data(_) => panic!("DATA"),
                    }
                }
                assert_eq!(interims > 0, at == 0, "{at}: {interims}");
            }
            drop(streams);
            settle(&cx).await;
            assert_eq!(rig.sections(), 0, "nothing is counted for ever");
        });
    }
}

/// Small ones are bounded by their number, which once ended the response.
#[test]
fn many_small_informational_responses_do_not_end_a_response() {
    run(65_535, 0, false, move |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 1).await;
        let id = streams[0].id();
        for _ in 0..100 {
            send_section(&rig.wire, id, b"\x08\x03103", false);
        }
        send_section(&rig.wire, id, &[0x88], true);
        settle(&cx).await;
        for _ in 0..MAX_QUEUED_EVENTS {
            let event = streams[0].next(&cx).await;
            assert!(matches!(event, ResponseEvent::Interim(_)), "{event:?}");
        }
        let event = streams[0].next(&cx).await;
        assert!(matches!(event, ResponseEvent::Head(..)), "{event:?}");
        assert!(streams[0].take_interim_dropped());
    });
}

/// A client that waits gets each one, however large and whatever others hold.
#[test]
fn a_consumer_that_waits_gets_every_informational_response() {
    run(65_535, 0, false, move |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 21).await;
        let block = large_section(*b"103", false);
        for stream in &streams[1..] {
            send_section(&rig.wire, stream.id(), &block, false);
        }
        settle(&cx).await;
        assert!(streams[20].take_interim_dropped(), "the room is used up");
        let mut reader = streams.swap_remove(0);
        let id = reader.id();
        let mut task = cx
            .spawn(move |cx: Cx| async move {
                for _ in 0..30 {
                    let event = reader.next(&cx).await;
                    assert!(matches!(event, ResponseEvent::Interim(_)), "{event:?}");
                }
                reader.take_interim_dropped()
            })
            .expect("spawn");
        for _ in 0..30 {
            settle(&cx).await;
            send_section(&rig.wire, id, &block, false);
        }
        assert!(!task.join(&cx).await.expect("reader"));
    });
}

/// Final heads and trailers cannot be dropped, so past their bound responses end,
/// and the reason is the client.
#[test]
fn heads_and_trailers_that_nobody_reads_are_bounded() {
    run(65_535, 0, false, move |cx, rig| async move {
        let mut streams = rig.unanswered(&cx, 100).await;
        let ids: Vec<u32> = streams.iter().map(ResponseStream::id).collect();
        let head = large_section(*b"200", true);
        for id in &ids {
            // The trailers are the same without the status.
            for (block, end) in [(&head[..], false), (&head[5..], true)] {
                send_section(&rig.wire, *id, block, end);
                settle(&cx).await;
                assert!(rig.sections() <= SECTION_BOUND);
            }
        }
        assert!(rig.sections() > SECTION_BOUND / 2);
        let (mut whole, mut slow) = (0, 0);
        for stream in &mut streams {
            loop {
                match within(&cx, stream, 1).await.expect("an event") {
                    ResponseEvent::Head(..) => {}
                    ResponseEvent::End(Ok(end)) => {
                        assert!(end.trailers.is_some());
                        break whole += 1;
                    }
                    ResponseEvent::End(Err(Failure::SlowClient)) => break slow += 1,
                    other => panic!("{other:?}"),
                }
            }
        }
        assert!(
            whole > 0 && slow > 0 && whole + slow == 100,
            "{whole} {slow}"
        );
        assert_eq!(rig.sections(), 0);
        assert!(rig.conn.accepts_streams(), "the connection goes on");
    });
}

/// cr-27xxrr: a read that was begun and given up is not a consumer that waits.
#[test]
fn a_read_that_was_given_up_lets_nothing_past_the_bounds() {
    for (status, bound) in [(*b"103", INTERIM_BOUND), (*b"200", SECTION_BOUND)] {
        run(65_535, 0, false, move |cx, rig| async move {
            let mut streams = rig.unanswered(&cx, 100).await;
            for stream in &mut streams {
                let limit = Duration::from_millis(1);
                let read = asupersync::time::timeout(cx.now(), limit, stream.next(&cx)).await;
                assert!(read.is_err(), "nothing came");
            }
            for stream in &streams {
                let block = large_section(status, false);
                send_section(&rig.wire, stream.id(), &block, false);
                settle(&cx).await;
                assert!(rig.sections() <= bound, "{}", rig.sections());
            }
            assert!(rig.sections() > bound / 2, "the room is used");
        });
    }
}

mod header_list;
