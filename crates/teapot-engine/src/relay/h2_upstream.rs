//! Adapts an upstream HTTP/2 stream to the exchange's semantic events.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use asupersync::Cx;
use asupersync::io::AsyncRead;
use asupersync::runtime::yield_now;
use teapot_core::codec::event::Event;
use teapot_core::codec::head::Head;
use teapot_core::codec::serialize::{Forwarding, OutFraming};
use teapot_core::flow::{Headers, Request, Scheme, WireBytes};
use teapot_core::http2_translate;

use super::client_watch::{Watch, Watched, watched};
use crate::gate::lease::Lease;
use crate::h2::upstream::{self as wire, ResponseEvent, ResponseStream};
use crate::obs::counters::OpenGuard;

const MAX_PENDING_INTERIMS: usize = 16;
/// Most memory for the informational responses that come during an upload and wait
/// for its end (bn-2fg17).
const PENDING_INTERIM_BYTES: usize = 64 * 1024;
/// Informational responses that an upload takes before others get their turn.
const EVENTS_AT_A_TIME: u32 = 16;

pub(super) struct Plan {
    pub fields: wire::RequestFields,
    pub upload: bool,
    /// The request goes whole, its end with its body.
    pub buffered: bool,
}

impl Plan {
    pub fn new(
        request: &Request,
        forwarding: Forwarding,
        scheme: Scheme,
        buffered: bool,
    ) -> Result<Self, String> {
        let fields = wire::RequestFields::new(
            http2_translate::prepare_request(request, forwarding)?,
            scheme,
        );
        let trailers = request.trailers.as_ref().filter(|_| buffered);
        let upload = trailers.is_some_and(|trailers| !trailers.is_empty())
            || !matches!(
                forwarding.framing,
                OutFraming::Length(0) | OutFraming::NoBody { .. }
            );
        Ok(Self {
            fields,
            upload,
            buffered,
        })
    }

    pub fn authority(&self) -> &str {
        self.fields.authority()
    }
}

pub(super) struct Leg {
    pub stream: ResponseStream,
    pub lease: Arc<Lease>,
    /// The request goes whole, its end with its body.
    pub buffered: bool,
    pub sent_headers: Headers,
    pub sent_target: WireBytes,
    pub captured_body: usize,
    pub upload_ended: bool,
    pub events: VecDeque<Event>,
    pub _open: OpenGuard,
}

/// Watch the downstream client and the pass without dropping the opener.
/// Once the owner has begun a write, it reports the wire disposition before
/// the relay chooses its final response or records the flow end.
pub(super) async fn open_watched<S, F>(
    cx: &Cx,
    watch: Watch<'_, S>,
    lease: &Lease,
    control: &wire::RelayOpen,
    open: F,
) -> Result<ResponseStream, wire::Failure>
where
    S: AsyncRead + Unpin,
    F: Future<Output = Result<ResponseStream, wire::Failure>>,
{
    let mut open = pin!(open);
    match Box::pin(watched(cx, watch, None, lease.cut(cx, open.as_mut()))).await {
        Watched::Done(Ok(result)) => return result,
        Watched::Done(Err(_)) => control.revoked(),
        Watched::Gone(gone) => control.client_gone(gone),
        Watched::ClientData | Watched::TimedOut => {}
    }
    open.await
}

pub(super) enum UploadResult {
    Sent(Result<(), wire::Failure>),
    Peer(ResponseEvent),
}

impl Leg {
    pub async fn upload(
        stream: &mut ResponseStream,
        events: &mut VecDeque<Event>,
        cx: &Cx,
        data: Vec<u8>,
        trailers: Option<Headers>,
    ) -> UploadResult {
        let upload = stream.upload();
        let send = upload.write(cx, data.into(), trailers);
        let answers = Pending { cx, stream, events };
        send_and_read(send, answers).await
    }
}

/// What a server answers during an upload.
trait Answers {
    fn next(&mut self) -> impl Future<Output = ResponseEvent> + Send;
    /// Informational responses do not stop an upload, including an upload whose first
    /// DATA frames have already been emitted.
    fn keep(&mut self, interim: Box<Head>);
}

/// The answers on a stream, those that wait for the end of the upload in `events`.
struct Pending<'a> {
    cx: &'a Cx,
    stream: &'a mut ResponseStream,
    events: &'a mut VecDeque<Event>,
}

impl Answers for Pending<'_> {
    async fn next(&mut self) -> ResponseEvent {
        self.stream.next(self.cx).await
    }

    fn keep(&mut self, interim: Box<Head>) {
        let pending = self.events.iter().map(|event| match event {
            Event::Head(head) => wire::head_size(head),
            _ => 0,
        });
        let size = pending.sum::<usize>() + wire::head_size(&interim);
        if self.events.len() >= 3 * MAX_PENDING_INTERIMS || size > PENDING_INTERIM_BYTES {
            self.stream.drop_interim();
            return;
        }
        let event = ResponseEvent::Interim(interim);
        event.enqueue(self.events).expect("informational event");
    }
}

/// Sends, and meanwhile takes what the server answers: each informational response
/// is kept, and any other event ends it.
///
/// A server can send informational responses without end. So the sending gets its turn
/// whatever is read, and so does everything else after [`EVENTS_AT_A_TIME`] of them:
/// the time limit around this, a stop and a revocation (cr-27xxrr).
async fn send_and_read(
    send: impl Future<Output = Result<(), wire::Failure>>,
    mut answers: impl Answers,
) -> UploadResult {
    let mut send = pin!(send);
    let mut taken = 0_u32;
    loop {
        let (event, done) = {
            let mut read = pin!(answers.next());
            poll_fn(|task| {
                let event = match read.as_mut().poll(task) {
                    // The answer: what is not sent yet is no longer wanted.
                    Poll::Ready(event) if !matches!(event, ResponseEvent::Interim(_)) => {
                        return Poll::Ready((Some(event), None));
                    }
                    Poll::Ready(event) => Some(event),
                    Poll::Pending => None,
                };
                let done = match send.as_mut().poll(task) {
                    Poll::Ready(done) => Some(done),
                    Poll::Pending if event.is_none() => return Poll::Pending,
                    Poll::Pending => None,
                };
                Poll::Ready((event, done))
            })
            .await
        };
        match event {
            Some(ResponseEvent::Interim(head)) => answers.keep(head),
            Some(event) => return UploadResult::Peer(event),
            None => {}
        }
        if let Some(done) = done {
            return UploadResult::Sent(done);
        }
        taken = taken.wrapping_add(1);
        if taken.is_multiple_of(EVENTS_AT_A_TIME) {
            yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::task::{Context, Waker};

    use teapot_core::codec::head::{MessageKind, ParsedBy, Refusal, StartLine};
    use teapot_core::flow::{HttpVersion, StatusLine, WireBytes};

    use super::*;

    fn interim() -> ResponseEvent {
        ResponseEvent::Interim(Box::new(Head {
            kind: MessageKind::Response,
            start: StartLine::Response {
                line: StatusLine {
                    version: HttpVersion::from_bytes(b"HTTP/2"),
                    status: 103,
                    reason: WireBytes::from(""),
                },
            },
            headers: Headers::default(),
            raw: Vec::new(),
            anomalies: Vec::new(),
            parsed_by: ParsedBy::Scanner(Refusal::Version),
        }))
    }

    /// A server whose informational responses never end. The test fails and does not
    /// hang if nothing else gets a turn.
    #[derive(Default)]
    struct Endless {
        taken: u32,
        kept: Arc<AtomicU32>,
    }

    impl Answers for Endless {
        fn next(&mut self) -> impl Future<Output = ResponseEvent> + Send {
            self.taken += 1;
            assert!(self.taken < 1000, "only the reading had a turn");
            std::future::ready(interim())
        }

        fn keep(&mut self, _: Box<Head>) {
            self.kept.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// cr-27xxrr: the sending gets its turn with each response that is read.
    #[test]
    fn endless_informational_responses_do_not_keep_an_upload_from_its_end() {
        let mut polls = 0;
        let send = poll_fn(|task| {
            polls += 1;
            task.waker().wake_by_ref();
            if polls < 5 {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        });
        let server = Endless::default();
        let kept = server.kept.clone();
        let done = pin!(send_and_read(send, server)).poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(done, Poll::Ready(UploadResult::Sent(Ok(())))));
        assert_eq!(kept.load(Ordering::Relaxed), 5);
    }

    /// And if it never ends, whatever is around it does: a time limit, a stop.
    #[test]
    fn endless_informational_responses_do_not_keep_others_from_their_turn() {
        let send = std::future::pending();
        let mut upload = pin!(send_and_read(send, Endless::default()));
        for _ in 0..10 {
            let turn = upload
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(turn.is_pending());
        }
    }
}
