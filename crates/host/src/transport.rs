//! iroh transport to the phone: one bi-stream per request, lazily connected,
//! connection reused and re-established once on failure. A phone that sleeps
//! between requests is woken via its push endpoint before connecting.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use iroh::endpoint::{presets, Connection};
use iroh::{Endpoint, EndpointId, SecretKey};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::config;
use crate::proto::{self, Request, Response};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a phone woken by a push gets to come up.
const WAKE_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The same if the user has to tap a notification first.
const TAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const WAKE_RETRY: Duration = Duration::from_secs(1);
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on one request round trip, including the user's fingerprint prompt.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

pub async fn bind(secret_key: SecretKey) -> Result<Endpoint> {
    Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .bind()
        .await
        .context("binding iroh endpoint")
}

pub struct Phone {
    endpoint: Endpoint,
    id: EndpointId,
    conn: Mutex<Option<Connection>>,
    last_request: std::sync::Mutex<Instant>,
    push: Option<Arc<Push>>,
}

impl Phone {
    pub fn new(endpoint: Endpoint, id: EndpointId) -> Self {
        Self {
            endpoint,
            id,
            conn: Mutex::new(None),
            last_request: std::sync::Mutex::new(Instant::now()),
            push: None,
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Time since the last request started or finished (or since creation).
    pub fn idle_for(&self) -> Duration {
        self.last_request.lock().expect("not poisoned").elapsed()
    }

    fn touch(&self) {
        *self.last_request.lock().expect("not poisoned") = Instant::now();
    }

    /// Enables waking the phone via push and keeping its endpoint (and
    /// the config file) up to date. Without this the phone must be listening.
    pub fn with_push(mut self, endpoint: Option<String>) -> Result<Self> {
        self.push = Some(Arc::new(Push::new(endpoint)?));
        Ok(self)
    }

    async fn connect_once(&self, timeout: Duration) -> Result<Connection> {
        tokio::time::timeout(timeout, self.endpoint.connect(self.id, proto::ALPN))
            .await
            .map_err(|_| anyhow!("timed out connecting to phone"))?
            .context("connecting to phone")
    }

    /// Connects, first waking the phone if it has a push endpoint. A woken
    /// phone needs a few seconds to start its endpoint, so keep retrying.
    async fn connect(&self) -> Result<Connection> {
        info!(phone = %self.id.fmt_short(), "connecting to phone");
        let Some(push) = &self.push else { return self.connect_once(CONNECT_TIMEOUT).await };
        let conn = match push.endpoint() {
            None => self.connect_once(CONNECT_TIMEOUT).await?,
            Some(url) => {
                let pushed = push.wake(&url).await;
                if let Err(e) = &pushed {
                    warn!("wake push failed ({e:#}); trying to connect anyway");
                }
                let timeout = if needs_tap(&url) { TAP_CONNECT_TIMEOUT } else { WAKE_CONNECT_TIMEOUT };
                let deadline = Instant::now() + timeout;
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    match self.connect_once(left).await {
                        Ok(conn) => break conn,
                        Err(e) if left > WAKE_RETRY => {
                            debug!("phone not up yet: {e:#}");
                            tokio::time::sleep(WAKE_RETRY).await;
                        }
                        Err(e) => {
                            return Err(match pushed {
                                Ok(()) => e.context("phone did not come up after the wake push"),
                                Err(p) => e.context(format!(
                                    "wake push failed: {p:#}; phone did not come up"
                                )),
                            })
                        }
                    }
                }
            }
        };
        let (push, refresh) = (push.clone(), conn.clone());
        tokio::spawn(async move { push.refresh(&refresh).await });
        Ok(conn)
    }

    /// Sends one request; on transport failure drops the cached connection and
    /// retries exactly once on a fresh one.
    pub async fn request(&self, req: &Request) -> Result<Response> {
        self.touch();
        let resp = self.request_inner(req).await;
        self.touch();
        resp
    }

    async fn request_inner(&self, req: &Request) -> Result<Response> {
        let frame = proto::encode(req)?;
        let mut guard = self.conn.lock().await;
        let mut fresh = false;
        if guard.as_ref().map_or(true, |c| c.close_reason().is_some()) {
            *guard = Some(self.connect().await?);
            fresh = true;
        }
        let conn = guard.as_ref().expect("connection set above");
        match roundtrip(conn, &frame).await {
            Ok(resp) => Ok(resp),
            Err(e) if fresh => {
                *guard = None;
                Err(e)
            }
            Err(e) => {
                warn!("phone request failed ({e:#}); reconnecting");
                *guard = None;
                let conn = self.connect().await?;
                let resp = roundtrip(&conn, &frame).await?;
                *guard = Some(conn);
                Ok(resp)
            }
        }
    }
}

/// The phone's push endpoint and the HTTP client to wake it.
struct Push {
    endpoint: std::sync::Mutex<Option<String>>,
    http: reqwest::Client,
}

impl Push {
    fn new(endpoint: Option<String>) -> Result<Self> {
        // reqwest is built without a default provider; iroh already uses aws-lc-rs.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let endpoint = endpoint.and_then(checked_push_url);
        // No redirects: the phone chooses the URL, it must not be able to
        // bounce the host's POST elsewhere. No idle pooled connections: wakes
        // are minutes apart and a pooled connection the server or a NAT
        // dropped silently makes the next POST fail.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(PUSH_TIMEOUT)
            .build()
            .context("building HTTP client")?;
        Ok(Self { endpoint: std::sync::Mutex::new(endpoint), http })
    }

    fn endpoint(&self) -> Option<String> {
        self.endpoint.lock().expect("not poisoned").clone()
    }

    /// POSTs a wake message to the push endpoint. The body is a constant: the
    /// phone only needs to know someone wants to connect. `TTL`/`Urgency` are
    /// the Web Push headers UnifiedPush servers understand. Retried once.
    async fn wake(&self, url: &str) -> Result<()> {
        info!("waking phone via push");
        if let Err(e) = self.post_wake(url).await {
            warn!("wake push failed ({e:#}); retrying once");
            self.post_wake(url).await?;
        }
        Ok(())
    }

    async fn post_wake(&self, url: &str) -> Result<()> {
        let req = self.http.post(url).header("TTL", "60").header("Urgency", "high");
        let req = if needs_tap(url) {
            // Shown by the ntfy app; tapping it opens phonetpm.
            req.header("X-Title", "phonetpm")
                .header("X-Click", "phonetpm://wake")
                .header("X-Priority", "high")
                .header("X-Tags", "key")
                .body("Tap to approve a phonetpm request")
        } else {
            req.body("wake")
        };
        req.send()
            .await
            .and_then(reqwest::Response::error_for_status)
            // Whoever knows the URL can wake the phone.
            .map_err(reqwest::Error::without_url)
            .context("sending push")?;
        Ok(())
    }

    /// Asks the phone for its current endpoint and persists a change. Phones
    /// predating `PushEndpoint` fail the stream; that just keeps the old value.
    async fn refresh(&self, conn: &Connection) {
        let resp = match proto::encode(&Request::PushEndpoint) {
            Ok(frame) => roundtrip(conn, &frame).await,
            Err(e) => Err(e.into()),
        };
        let new = match resp {
            Ok(Response::PushEndpoint(new)) => new.and_then(checked_push_url),
            Ok(other) => {
                return debug!("unexpected response to PushEndpoint: {}", response_kind(&other))
            }
            Err(e) => return debug!("phone did not report a push endpoint: {e:#}"),
        };
        {
            let mut cur = self.endpoint.lock().expect("not poisoned");
            if *cur == new {
                return;
            }
            cur.clone_from(&new);
        }
        info!(present = new.is_some(), "phone push endpoint changed");
        let saved = config::load_config().and_then(|mut cfg| {
            cfg.push_endpoint = new;
            config::save_config(&cfg)
        });
        if let Err(e) = saved {
            warn!("saving push endpoint: {e:#}");
        }
    }
}

/// Whether the endpoint is a plain ntfy topic, whose notification the user has
/// to tap. The phone marks those with the fragment `#tap`, which is not sent.
fn needs_tap(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| u.fragment() == Some("tap"))
}

/// Accepts a push endpoint only if it is an `https` URL; anything else is
/// dropped (and never POSTed to). The URL itself is not logged.
pub fn checked_push_url(url: String) -> Option<String> {
    match reqwest::Url::parse(&url) {
        Ok(u) if u.scheme() == "https" && u.host().is_some() => Some(url),
        _ => {
            warn!("ignoring push endpoint from the phone: not an https URL");
            None
        }
    }
}

/// Variant name of a response, for logs and errors that must not carry the
/// payload.
pub fn response_kind(resp: &Response) -> &'static str {
    match resp {
        Response::Paired { .. } => "Paired",
        Response::Keys(_) => "Keys",
        Response::Signature(_) => "Signature",
        Response::SharedSecret(_) => "SharedSecret",
        Response::Denied => "Denied",
        Response::UnknownKey => "UnknownKey",
        Response::Error(_) => "Error",
        Response::PushEndpoint(_) => "PushEndpoint",
        Response::FileKey(_) => "FileKey",
        Response::Undecryptable => "Undecryptable",
    }
}

async fn roundtrip(conn: &Connection, frame: &[u8]) -> Result<Response> {
    tokio::time::timeout(REQUEST_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await.context("opening stream")?;
        send.write_all(frame).await.context("sending request")?;
        send.finish().context("finishing stream")?;
        let mut len = [0u8; 4];
        recv.read_exact(&mut len).await.context("reading response length")?;
        let len = proto::check_len(u32::from_be_bytes(len))?;
        let mut body = vec![0u8; len];
        recv.read_exact(&mut body).await.context("reading response body")?;
        let resp: Response = proto::decode(&body)?;
        // Never log payloads: they carry signatures, shared secrets, push URLs.
        debug!(response = response_kind(&resp), len, "phone response");
        Ok(resp)
    })
    .await
    .map_err(|_| anyhow!("timed out waiting for phone"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    async fn local_endpoint() -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .alpns(vec![proto::ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    fn kx_group(conn: &Connection) -> Option<NamedGroup> {
        conn.handshake_data()?
            .downcast::<noq::crypto::rustls::HandshakeData>()
            .ok()?
            .negotiated_key_exchange_group
    }

    /// The request `post_wake` sends to `path`, in lower case.
    async fn wake_request(path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{path}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            loop {
                let mut chunk = [0u8; 4096];
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0, "connection closed early");
                req.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8(req.clone()).unwrap().to_ascii_lowercase();
                let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                let length = format!("content-length: {}", body.len());
                if head.lines().any(|l| l == length) {
                    sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.unwrap();
                    return text;
                }
            }
        });
        Push::new(None).unwrap().post_wake(&url).await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn only_tap_endpoints_get_a_notification() {
        let tap = wake_request("/topic#tap").await;
        assert!(tap.starts_with("post /topic http/1.1\r\n"), "{tap}");
        assert!(tap.contains("\r\nx-click: phonetpm://wake\r\n"), "{tap}");
        assert!(tap.ends_with("\r\n\r\ntap to approve a phonetpm request"), "{tap}");
        let plain = wake_request("/up123?up=1").await;
        assert!(!plain.contains("\r\nx-"), "{plain}");
        assert!(plain.ends_with("\r\n\r\nwake"), "{plain}");
    }

    #[tokio::test]
    async fn wake_errors_omit_the_push_url() {
        let push = Push::new(None).unwrap();
        // Nothing listens on port 1.
        let err = push.post_wake("http://127.0.0.1:1/secret-topic").await.unwrap_err();
        assert!(!format!("{err:#}").contains("secret-topic"), "{err:#}");
    }

    #[tokio::test]
    async fn link_negotiates_x25519mlkem768() {
        let (server, client) = (local_endpoint().await, local_endpoint().await);
        let accept = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await.unwrap().await.unwrap() }
        });
        let conn = client.connect(server.addr(), proto::ALPN).await.unwrap();
        let incoming = accept.await.unwrap();
        assert_eq!(kx_group(&conn), Some(NamedGroup::X25519MLKEM768));
        assert_eq!(kx_group(&incoming), Some(NamedGroup::X25519MLKEM768));
    }

    /// Needs sockets, which the macOS build sandbox forbids.
    mod with_phone {
        use super::*;
        use crate::testphone::TestPhone;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        fn requests() -> [Request; 2] {
            [
                Request::Sign { key_id: "k".into(), data: vec![1], description: Some("login".into()) },
                Request::Ecdh { key_id: "k".into(), peer_public_key: vec![1], description: None },
            ]
        }

        /// `phone` with a push endpoint, and the number of pushes to it.
        async fn with_counted_pushes(mut phone: Phone) -> (Phone, Arc<AtomicUsize>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/topic#tap", listener.local_addr().unwrap());
            let count = Arc::new(AtomicUsize::new(0));
            tokio::spawn({
                let count = count.clone();
                async move {
                    while let Ok((mut sock, _)) = listener.accept().await {
                        count.fetch_add(1, SeqCst);
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let _ = sock.read(&mut [0u8; 4096]).await;
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
                    }
                }
            });
            let push = Push::new(None).unwrap();
            // Not through `checked_push_url`, which wants https.
            *push.endpoint.lock().unwrap() = Some(url);
            phone.push = Some(Arc::new(push));
            (phone, count)
        }

        #[tokio::test]
        async fn request_is_sent_again_if_the_connection_dies() {
            for req in requests() {
                let (mut user, phone) = TestPhone::start().await;
                let (phone, pushes) = with_counted_pushes(phone).await;
                let answer = async {
                    for _ in 0..3 {
                        let asked = user.next().await;
                        assert_eq!(asked.request, req);
                        asked.conn.close(0u32.into(), b"");
                    }
                    let asked = user.next().await;
                    assert_eq!(asked.request, req);
                    asked.answer(&Response::Signature(vec![7])).await;
                };
                let (resp, ()) = tokio::join!(phone.request(&req), answer);
                assert_eq!(resp.unwrap(), Response::Signature(vec![7]));
                assert_eq!(pushes.load(SeqCst), 1, "pushes for one request");
            }
        }

        #[tokio::test]
        async fn answers_are_final() {
            for resp in [Response::Denied, Response::UnknownKey, Response::Error("no".into())] {
                for req in requests() {
                    let (mut user, phone) = TestPhone::start().await;
                    let (phone, _) = with_counted_pushes(phone).await;
                    let answer = async {
                        let asked = user.next().await;
                        let conn = asked.conn.clone();
                        asked.answer(&resp).await;
                        conn.close(0u32.into(), b"");
                    };
                    let (got, ()) = tokio::join!(phone.request(&req), answer);
                    assert_eq!(got.unwrap(), resp);
                    user.expect_quiet().await;
                }
            }
        }

        /// The phone closes connections from hosts it does not know.
        #[tokio::test]
        async fn unpaired_host_does_not_ask_again() {
            let (mut user, phone) = TestPhone::start().await;
            let (phone, _) = with_counted_pushes(phone).await;
            let refuse = async { user.next().await.conn.close(proto::CLOSE_NOT_ACCEPTED.into(), b"not paired") };
            let [req, _] = requests();
            let (resp, ()) = tokio::join!(phone.request(&req), refuse);
            resp.unwrap_err();
            user.expect_quiet().await;
        }
    }
}
