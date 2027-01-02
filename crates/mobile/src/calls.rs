//! Requests waiting for the user. Hosts send a request again if the connection
//! dies before the answer, so a request is not tied to the stream it came on:
//! the same one from the same host on a new connection takes over the first,
//! which the user may still be looking at, instead of becoming a second one.
//!
//! The answer goes to the latest stream only, once, and to nobody if that
//! stream is gone by then. So no approval is ever used for a later request.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointId;
use parking_lot::Mutex;
use phonetpm_proto as proto;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinError;

use crate::{Handler, Response};

/// Concurrent handler calls, each occupying a blocking-pool thread.
const MAX_HANDLER_CALLS: usize = 8;
/// How long a request can be taken over after its connection was lost. Hosts
/// take about 10 s to notice a dead one, then dial again every 5 to 10 s.
pub(crate) const RESUME_TIMEOUT: Duration = Duration::from_secs(30);

/// Never repeats within the process, not even across nodes.
pub(crate) fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Whether the user has to approve `req`. Everything else is answered at once.
pub(crate) fn needs_user(req: &proto::Request) -> bool {
    !matches!(req, proto::Request::ListKeys | proto::Request::PushEndpoint)
}

/// A request the handler is working on.
struct Call {
    id: u64,
    peer: EndpointId,
    request: proto::Request,
    /// The connection and the stream the request last came on.
    conn: u64,
    stream: u64,
    /// `None` once that stream was lost.
    answer: Option<oneshot::Sender<Response>>,
}

/// A stream waiting for the answer to a call.
pub(crate) struct Ticket {
    call: u64,
    stream: u64,
    /// Fails if the request ends without an answer, or came again elsewhere.
    pub(crate) answer: oneshot::Receiver<Response>,
}

/// How a stream ended before the answer.
pub(crate) enum Left {
    /// The host no longer wants the answer.
    Cancelled,
    /// The connection is gone; the host may ask again on a new one.
    Lost,
}

pub(crate) struct Calls {
    handler: Arc<dyn Handler>,
    permits: Semaphore,
    resume_timeout: Duration,
    /// Calls that can still be answered or taken over.
    open: Mutex<Vec<Call>>,
}

impl Calls {
    pub(crate) fn new(handler: Arc<dyn Handler>, resume_timeout: Duration) -> Arc<Self> {
        let permits = Semaphore::new(MAX_HANDLER_CALLS);
        Arc::new(Calls { handler, permits, resume_timeout, open: Mutex::default() })
    }

    pub(crate) fn handler(&self) -> &Arc<dyn Handler> {
        &self.handler
    }

    /// Answers a request the user does not get to see.
    pub(crate) async fn answer_now(&self, peer: EndpointId, request: proto::Request) -> Result<Response, JoinError> {
        let _permit = self.permits.acquire().await;
        let handler = self.handler.clone();
        tokio::task::spawn_blocking(move || handler.handle(next_id(), peer.to_string(), request.into())).await
    }

    /// Hands the request to the handler, or takes over the open call it was
    /// sent for before.
    pub(crate) fn submit(self: &Arc<Self>, peer: EndpointId, conn: u64, request: proto::Request) -> Ticket {
        let (tx, answer) = oneshot::channel();
        let stream = next_id();
        let mut open = self.open.lock();
        // The same request twice on one connection is two requests: hosts only
        // send one again after losing the connection. They never do so for a
        // pairing.
        let resent = open.iter_mut().find(|c| {
            c.peer == peer && c.conn != conn && c.request == request && !matches!(request, proto::Request::Pair { .. })
        });
        let call = match resent {
            Some(c) => {
                (c.conn, c.stream, c.answer) = (conn, stream, Some(tx));
                c.id
            }
            None => {
                let id = next_id();
                open.push(Call { id, peer, request: request.clone(), conn, stream, answer: Some(tx) });
                tokio::spawn(self.clone().run(id, peer, request));
                id
            }
        };
        Ticket { call, stream, answer }
    }

    async fn run(self: Arc<Self>, id: u64, peer: EndpointId, request: proto::Request) {
        // Held until the blocking handler call returns.
        let _permit = self.permits.acquire().await;
        if !self.open.lock().iter().any(|c| c.id == id) {
            // Given up before its turn came.
            return;
        }
        let handler = self.handler.clone();
        let answer = tokio::task::spawn_blocking(move || handler.handle(id, peer.to_string(), request.into())).await;
        let stream = self.take(|c| c.id == id).and_then(|call| call.answer);
        if let (Ok(answer), Some(stream)) = (answer, stream) {
            // Nobody to tell if the stream ended just now.
            let _ = stream.send(answer);
        }
    }

    /// The stream of `ticket` ended before the answer. Does nothing if the
    /// request came again on another one.
    pub(crate) fn leave(self: &Arc<Self>, ticket: &Ticket, left: Left) {
        let (call, stream) = (ticket.call, ticket.stream);
        let mut open = self.open.lock();
        let Some(at) = open.iter().position(|c| c.id == call && c.stream == stream) else { return };
        let resumable = matches!(left, Left::Lost) && !matches!(open[at].request, proto::Request::Pair { .. });
        if !resumable {
            open.swap_remove(at);
            return;
        }
        open[at].answer = None;
        drop(open);
        let calls = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(calls.resume_timeout).await;
            calls.take(|c| c.id == call && c.stream == stream);
        });
    }

    fn take(&self, which: impl Fn(&Call) -> bool) -> Option<Call> {
        let mut open = self.open.lock();
        let at = open.iter().position(which)?;
        Some(open.swap_remove(at))
    }
}
