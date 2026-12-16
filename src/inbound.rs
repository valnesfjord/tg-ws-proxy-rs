//! The inbound layer: every listener protocol reduces a client to a
//! [`Session`], and everything after that is shared.
//!
//! An inbound owns only its handshake — MTProto's secret check and FakeTLS
//! camouflage, SOCKS5's destination lookup — up to the point where the DC,
//! the transport framing and the client's obfuscation, if any, are known.
//! [`serve`] bounds every handshake with the same timeout; `proxy` then
//! builds the relay init and Telegram-side ciphers once and runs the routing
//! ladder and bridges, none of which know which listener a client came in on.
//!
//! A new listener protocol is an [`Inbound`] impl, plus a [`Listener`] bound
//! for it in `server`.

pub(crate) mod mtproto;
pub mod socks;
#[cfg(target_os = "linux")]
mod transparent;

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures_util::future::Either;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tracing::debug;

use crate::config::Config;
use crate::crypto::{AesCtr256, ProtoTag};
use crate::faketls::{
    TLS_MAX_RECORD_PAYLOAD, TLS_READ_HEADROOM, read_tls_appdata, write_tls_appdata,
};
use crate::inbound::mtproto::MtProto;
use crate::inbound::socks::Socks5;
use crate::pool::WsPool;
use crate::proxy;
use crate::runtime::Runtime;

/// A client whose inbound handshake is done, in the only terms the routing
/// and bridging core needs.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Session {
    Local(LocalSession),
    Volunteer(crate::relay::Tunnel),
}
pub(crate) struct LocalSession {
    pub(crate) reader: ClientReader,
    pub(crate) writer: ClientWriter,
    pub(crate) transport: Option<MtprotoTransport>,
    #[cfg(target_os = "linux")]
    pub(crate) intercepted: Option<Box<Intercepted>>,
}

pub(crate) struct MtprotoTransport {
    /// Signed DC index: negative for a media DC.
    pub(crate) dc_idx: i16,
    pub(crate) proto: ProtoTag,
    /// The client's transport obfuscation as `(decrypt, encrypt)`, or `None`
    /// for a plain transport.
    pub(crate) obfuscation: Option<(AesCtr256, AesCtr256)>,
}

#[cfg(target_os = "linux")]
pub(crate) struct Intercepted {
    pub(crate) destination: SocketAddr,
    pub(crate) header: Vec<u8>,
    pub(crate) dc_idx: Option<i16>,
}

impl Session {
    pub(crate) fn mtproto(
        reader: ClientReader,
        writer: ClientWriter,
        transport: MtprotoTransport,
    ) -> Self {
        Self::Local(LocalSession {
            reader,
            writer,
            transport: Some(transport),
            #[cfg(target_os = "linux")]
            intercepted: None,
        })
    }
}
impl LocalSession {
    pub(crate) fn track_activity(&mut self) -> ClientActivity {
        let activity = ClientActivity(Arc::new(Mutex::new(Instant::now())));
        self.reader.tcp.activity = Some(activity.clone());
        self.writer.tcp.activity = Some(activity.clone());
        activity
    }
}

#[derive(Clone)]
pub(crate) struct ClientActivity(Arc<Mutex<Instant>>);

impl ClientActivity {
    /// A clock that starts now, for a connection that is not a [`Session`].
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    pub(crate) fn record(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }

    pub(crate) async fn wait_for_idle(&self, timeout: Duration) {
        loop {
            let elapsed = self.0.lock().unwrap().elapsed();
            if elapsed >= timeout {
                return;
            }
            // Leave the timer armed until the previous deadline; active sessions
            // only have to recheck once per idle interval.
            tokio::time::sleep(timeout - elapsed).await;
        }
    }
}

/// A way for a client to reach a listener, as offered to the user to copy.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Link {
    /// The [`Inbound::NAME`] of the listener it reaches.
    pub(crate) inbound: &'static str,
    /// What the link is for, e.g. a Telegram app or a router service.
    pub(crate) label: &'static str,
    pub(crate) url: String,
}

/// How a failed handshake ends the connection.
pub(crate) enum Reject {
    /// Close it now.
    Close,
    /// Drain until EOF or the ordinary client idle deadline so a rejected
    /// handshake does not cause an immediate FIN.
    /// The writer is held too: dropping a write half sends FIN, the very
    /// signal draining withholds.
    Drain(ClientReader, ClientWriter),
    /// A FakeTLS hello that is not ours: relay the connection, starting with
    /// `sent`, to the real site at `domain`, as an ordinary web server there
    /// would answer.  Runs outside the handshake timeout.
    Mask {
        reader: OwnedReadHalf,
        writer: OwnedWriteHalf,
        sent: Vec<u8>,
        domain: String,
    },
}

/// One listener protocol.
pub(crate) trait Inbound: Send + Sync + 'static {
    /// Names the protocol in logs.
    const NAME: &'static str;

    /// Run this protocol's handshake on an accepted client. [`serve`] bounds
    /// it with the handshake timeout; a rejection is logged here, where the
    /// reason is known.
    fn handshake(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        config: &Config,
        runtime: &Runtime,
    ) -> impl Future<Output = Result<Session, Reject>> + Send;

    /// The links a user copies into a client to reach this listener at
    /// `addr`.
    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link>;
}

/// Serve one accepted client of `inbound` for the rest of its life.
pub(crate) async fn serve<I: Inbound>(
    inbound: &I,
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) {
    if let Some(mark) = config.outbound_mark
        && (runtime.outbound().firewall_mark() != Some(mark)
            || pool.runtime().outbound().firewall_mark() != Some(mark))
    {
        tracing::error!(%peer, "configured outbound mark does not match the runtime and pool");
        return;
    }
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(120));
    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "macos",
        windows
    ))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(30))
        .with_retries(3);
    if let Err(error) = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
        debug!("[{}] TCP keepalive configuration failed: {}", peer, error);
    }
    let timeout = Duration::from_secs(config.handshake_timeout);
    let idle_timeout = Duration::from_secs(config.client_idle_timeout);
    // No arm awaits: the handshake's result, ciphers included, stays a
    // temporary of this statement instead of part of the session's state.
    let rest =
        match tokio::time::timeout(timeout, inbound.handshake(stream, peer, &config, &runtime))
            .await
        {
            Ok(Ok(Session::Volunteer(tunnel))) => {
                Either::Left(Either::Right(Box::pin(async move {
                    if let Err(e) = tunnel.serve(runtime).await {
                        debug!("Volunteer tunnel closed: {e}");
                    }
                })))
            }
            Ok(Ok(Session::Local(session))) => Either::Left(Either::Left(proxy::serve_session(
                peer, session, config, pool, runtime,
            ))),
            Ok(Err(Reject::Drain(reader, writer))) => Either::Right(Either::Left(async move {
                let _writer = writer;
                reader.drain(idle_timeout).await;
            })),
            // Keep the optional masking relay out of every ordinary session's state.
            Ok(Err(Reject::Mask {
                reader,
                writer,
                sent,
                domain,
            })) => Either::Right(Either::Right(Box::pin(async move {
                let outbound = runtime.outbound();
                crate::faketls::faketls_mask(
                    outbound,
                    &domain,
                    443,
                    &sent,
                    reader,
                    writer,
                    idle_timeout,
                )
                .await;
            }))),
            Ok(Err(Reject::Close)) => return,
            Err(_) => {
                debug!("[{}] {} handshake timeout", peer, I::NAME);
                return;
            }
        };
    rest.await;
}

// ─── Listeners ───────────────────────────────────────────────────────────────

/// A listener the configuration enables, not bound yet.
pub(crate) struct Planned {
    pub(crate) addr: SocketAddr,
    inbound: Arc<dyn Spawn>,
}

impl Planned {
    fn new(addr: SocketAddr, inbound: impl Inbound) -> Self {
        Self {
            addr,
            inbound: Arc::new(inbound),
        }
    }

    pub(crate) fn links(&self, config: &Config) -> Vec<Link> {
        self.inbound.links(self.addr, config)
    }

    pub(crate) async fn bind(self) -> io::Result<Listener> {
        #[cfg(target_os = "linux")]
        if self.inbound.name() == transparent::Transparent::NAME {
            return Ok(Listener {
                socket: transparent::bind(self.addr)?,
                planned: self,
            });
        }
        Ok(Listener {
            socket: TcpListener::bind(self.addr).await?,
            planned: self,
        })
    }
}

/// Every listener `config` enables, MTProto first, at its configured address.
/// The one place a listener protocol is registered: the server binds these
/// and `--print-links` describes them. `Err` carries the unparsable address.
pub(crate) fn planned(config: &Config) -> Result<Vec<Planned>, String> {
    #[allow(unused_mut)] // Linux appends TPROXY sockets.
    let mut listeners = if config.transparent {
        Vec::new()
    } else {
        explicit_listeners(config)?
    };
    if let Some(_port) = config.interception_port() {
        #[cfg(not(target_os = "linux"))]
        return Err("--transparent requires Linux".into());
        #[cfg(target_os = "linux")]
        {
            use std::net::{Ipv4Addr, Ipv6Addr};
            crate::transparent::validate(config)?;
            for addr in [
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), _port),
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), _port),
            ] {
                listeners.push(Planned::new(addr, transparent::Transparent));
            }
        }
    }
    if let Some(addr) = config.relay_listen {
        if cfg!(target_os = "android") || config.interception_port().is_some() {
            return Err("relay listener unavailable".into());
        }
        listeners.push(Planned::new(addr, crate::relay::Listener));
    }
    Ok(listeners)
}

fn explicit_listeners(config: &Config) -> Result<Vec<Planned>, String> {
    let host = config.bind_host();
    let mtproto = format!("{}:{}", host, config.port);
    let addr = host
        .parse()
        .map(|ip| SocketAddr::new(ip, config.port))
        .or_else(|_| mtproto.parse())
        .map_err(|_| mtproto)?;
    let mut all = vec![Planned::new(addr, MtProto)];
    if config.socks_enabled {
        all.push(Planned::new(
            SocketAddr::new(config.socks_host, config.socks_port),
            Socks5,
        ));
    }
    Ok(all)
}

/// A bound listener and the protocol it speaks.
pub(crate) struct Listener {
    socket: TcpListener,
    planned: Planned,
}

impl Listener {
    pub(crate) fn name(&self) -> &'static str {
        self.planned.inbound.name()
    }

    /// The bound address: the configured one with any port 0 resolved.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap_or(self.planned.addr)
    }

    /// This listener's links, on the address it is actually bound to.
    pub(crate) fn links(&self, config: &Config) -> Vec<Link> {
        self.planned.inbound.links(self.addr(), config)
    }

    /// Serve an accepted client on its own task, which holds `permit` for
    /// the life of the connection.
    pub(crate) fn spawn(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
        config: Arc<Config>,
        pool: Arc<WsPool>,
        runtime: Arc<Runtime>,
    ) {
        Arc::clone(&self.planned.inbound).spawn(stream, peer, permit, config, pool, runtime);
    }
}

/// The object-safe side of [`Inbound`], whose `handshake` future has no name
/// to put behind `dyn`. Spawning inside the generic impl also keeps each
/// protocol's connection future inline in its task instead of boxed.
trait Spawn: Send + Sync {
    fn name(&self) -> &'static str;

    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link>;

    fn spawn(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
        config: Arc<Config>,
        pool: Arc<WsPool>,
        runtime: Arc<Runtime>,
    );
}

impl<I: Inbound> Spawn for I {
    fn name(&self) -> &'static str {
        I::NAME
    }

    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link> {
        Inbound::links(self, addr, config)
    }

    fn spawn(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
        config: Arc<Config>,
        pool: Arc<WsPool>,
        runtime: Arc<Runtime>,
    ) {
        tokio::spawn(async move {
            let _permit = permit;
            serve(&*self, stream, peer, config, pool, runtime).await;
        });
    }
}

/// Accepts from whichever of a non-empty set of listeners is ready.
pub(crate) struct Listeners {
    all: Vec<Listener>,
    next: usize,
}

impl Listeners {
    pub(crate) fn new(all: Vec<Listener>) -> Self {
        assert!(!all.is_empty(), "at least one listener is required");
        Self { all, next: 0 }
    }

    /// Wait for a client on any listener; cancel-safe, like
    /// [`TcpListener::accept`]. Each call starts polling one listener further
    /// on, so a busy listener cannot starve the others.
    pub(crate) async fn accept(&mut self) -> (&Listener, io::Result<(TcpStream, SocketAddr)>) {
        let start = self.next;
        self.next = (start + 1) % self.all.len();
        let all = &self.all;
        poll_fn(|cx| {
            for offset in 0..all.len() {
                let listener = &all[(start + offset) % all.len()];
                if let Poll::Ready(accepted) = listener.socket.poll_accept(cx) {
                    return Poll::Ready((listener, accepted));
                }
            }
            Poll::Pending
        })
        .await
    }
}

// ─── Client stream ───────────────────────────────────────────────────────────

/// Plain TCP can start small and grow on the first full read. A FakeTLS
/// record must fit on the very first read, even for an otherwise idle client.
pub(crate) const INITIAL_READ_BUF_SIZE: usize = 1024;

/// With `--listen-faketls-domain` a client read is a whole TLS record, and
/// `read_tls_appdata` reports a record that does not fit as `Ok(0)` — which
/// every bridge loop reads as EOF and silently ends the session. Sizing this
/// to the same tolerance the inbound handshake already accepts keeps a client
/// that emits a slightly oversized record working, for 256 bytes per
/// connection.
pub(crate) const CLIENT_READ_BUF_SIZE: usize = TLS_MAX_RECORD_PAYLOAD + TLS_READ_HEADROOM;

/// The client's side of a session, with any listener camouflage removed.
pub(crate) struct ClientReader {
    tcp: TrackedIo<OwnedReadHalf>,
    pending: Option<PendingData>,
    faketls: bool,
}

/// Handshake bytes that arrived in the same FakeTLS record as the MTProto
/// init, returned by the first reads of the session.
#[derive(Default)]
pub(crate) struct PendingData {
    data: Vec<u8>,
    offset: usize,
}

impl PendingData {
    pub(crate) fn from_record(data: Vec<u8>, offset: usize) -> Self {
        Self { data, offset }
    }

    fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        let remaining = self.data.get(self.offset..)?;
        if remaining.is_empty() {
            return None;
        }

        let n = std::cmp::min(buf.len(), remaining.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        self.offset += n;
        if self.offset == self.data.len() {
            self.data = Vec::new();
            self.offset = 0;
        }
        Some(n)
    }
}

impl ClientReader {
    pub(crate) fn new(tcp: OwnedReadHalf, faketls_pending: Option<PendingData>) -> Self {
        Self {
            tcp: TrackedIo::new(tcp),
            faketls: faketls_pending.is_some(),
            pending: faketls_pending,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn replay(&mut self, data: Vec<u8>, offset: usize) {
        debug_assert!(!self.faketls);
        self.pending = Some(PendingData::from_record(data, offset));
    }

    /// Cancel a pending route when the MTProto client leaves. Peek so the
    /// first transport frame stays intact for the bridge. With data already
    /// queued, readability stays set, so check the FIN flag on a timer.
    pub(crate) async fn wait_for_disconnect(&self, flush_grace: Duration, buffered: bool) {
        let socket = self.tcp.inner.as_ref();
        match socket.peek(&mut [0]).await {
            Err(_) => return,
            Ok(0)
                if !buffered
                    && !self
                        .pending
                        .as_ref()
                        .is_some_and(|p| p.offset < p.data.len()) =>
            {
                return;
            }
            Ok(0) => {}
            Ok(_) => loop {
                match socket.ready(Interest::READABLE | Interest::ERROR).await {
                    Ok(ready) if ready.is_error() => return,
                    Ok(ready) if ready.is_read_closed() => break,
                    Ok(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                    Err(_) => return,
                }
            },
        }
        // A sender may half-close immediately after its last frame. Give an
        // in-progress dial time to carry those bytes to a healthy upstream.
        tokio::time::sleep(flush_grace).await;
    }

    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(n) = self.pending.as_mut().and_then(|pending| pending.read(buf)) {
            return Ok(n);
        }
        if self.faketls {
            read_tls_appdata(&mut self.tcp, buf).await
        } else {
            self.tcp.read(buf).await
        }
    }

    pub(crate) fn relay_buffer(&self) -> Vec<u8> {
        vec![
            0;
            if self.faketls {
                CLIENT_READ_BUF_SIZE
            } else {
                INITIAL_READ_BUF_SIZE
            }
        ]
    }

    pub(crate) async fn read_relay(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let n = self.read(buf).await?;
        if n == buf.len() && n < CLIENT_READ_BUF_SIZE {
            buf.resize(CLIENT_READ_BUF_SIZE, 0);
        }
        Ok(n)
    }

    async fn drain(mut self, idle_timeout: Duration) {
        let mut buf = [0; 512];
        loop {
            let read = self.tcp.read(&mut buf);
            let result = if idle_timeout.is_zero() {
                read.await
            } else {
                let Ok(result) = tokio::time::timeout(idle_timeout, read).await else {
                    return;
                };
                result
            };
            if !matches!(result, Ok(1..)) {
                return;
            }
        }
    }
}

pub(crate) struct ClientWriter {
    tcp: TrackedIo<OwnedWriteHalf>,
    faketls: bool,
}

impl ClientWriter {
    pub(crate) fn new(tcp: OwnedWriteHalf, faketls: bool) -> Self {
        Self {
            tcp: TrackedIo::new(tcp),
            faketls,
        }
    }

    pub(crate) async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.faketls {
            write_tls_appdata(&mut self.tcp, data).await
        } else {
            self.tcp.write_all(data).await
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn shutdown(&mut self) -> io::Result<()> {
        self.tcp.shutdown().await
    }
}

// A single FakeTLS record or WebSocket message can take multiple socket reads
// or writes. Each successful partial transfer extends the idle deadline.
struct TrackedIo<T> {
    inner: T,
    activity: Option<ClientActivity>,
}

impl<T> TrackedIo<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            activity: None,
        }
    }

    fn record(&self, n: usize) {
        if n != 0
            && let Some(activity) = &self.activity
        {
            activity.record();
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TrackedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.record(buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TrackedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.record(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
