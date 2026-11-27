//! Adapts an upstream HTTP/2 stream to the exchange's semantic events.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;

use asupersync::Cx;
use asupersync::io::AsyncRead;
use teapot_core::codec::event::Event;
use teapot_core::codec::serialize::{Forwarding, OutFraming};
use teapot_core::flow::{Headers, Request, Scheme, WireBytes};
use teapot_core::http2_translate;

use super::client_watch::{Watch, Watched, watched};
use crate::gate::lease::Lease;
use crate::h2::upstream::{self as wire, ResponseEvent, ResponseStream};
use crate::obs::counters::OpenGuard;

const MAX_PENDING_INTERIMS: usize = 16;

pub(super) struct Plan {
    pub fields: wire::RequestFields,
    pub upload: bool,
    pub buffered_end: Option<Headers>,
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
        let buffered_end = buffered.then(|| request.trailers.clone().unwrap_or_default());
        let upload = buffered_end
            .as_ref()
            .is_some_and(|trailers| !trailers.is_empty())
            || !matches!(
                forwarding.framing,
                OutFraming::Length(0) | OutFraming::NoBody { .. }
            );
        Ok(Self {
            fields,
            upload,
            buffered_end,
        })
    }

    pub fn authority(&self) -> &str {
        self.fields.authority()
    }
}

pub(super) struct Leg {
    pub stream: ResponseStream,
    pub lease: Arc<Lease>,
    pub buffered_end: Option<Headers>,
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
        use std::future::{Future, poll_fn};
        use std::pin::pin;
        use std::task::Poll;

        let upload = stream.upload();
        let mut send = pin!(upload.write(cx, data.into(), trailers));
        loop {
            let mut read = pin!(stream.next(cx));
            let result = poll_fn(|task| {
                if let Poll::Ready(event) = read.as_mut().poll(task) {
                    return Poll::Ready(UploadResult::Peer(event));
                }
                send.as_mut().poll(task).map(UploadResult::Sent)
            })
            .await;
            // Informational responses do not stop an upload, including an
            // upload whose first DATA frames have already been emitted.
            match result {
                UploadResult::Peer(event @ ResponseEvent::Interim(_)) => {
                    if events.len() >= 3 * MAX_PENDING_INTERIMS {
                        return UploadResult::Sent(Err(wire::Failure::Invalid(
                            "too many HTTP/2 informational responses during upload",
                        )));
                    }
                    event.enqueue(events).expect("informational event");
                }
                outcome => return outcome,
            }
        }
    }
}
