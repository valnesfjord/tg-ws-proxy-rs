//! Core proxy logic: routing, re-encryption bridge, TCP fallback.
//!
//! Flow for each inbound client connection:
//!
//! ```text
//!  Telegram client
//!       │  MTProto (port 1443) or SOCKS5
//!       ▼
//!  [inbound::serve]   ← the listener's handshake yields a Session:
//!       │                DC, framing, client obfuscation
//!       ▼
//!  [select_upstream]  ← the fallback ladder: pooled/direct WebSocket,
//!       │                Cloudflare Worker, Cloudflare proxy (H2/WS), upstream
//!       │                MTProto proxy, and finally raw TCP
//!       ▼
//!  [bridge_ws / bridge_relay / bridge_tcp]  ← bidirectional re-encryption
//! ```
//!
//! Routing and bridging are deliberately separated: [`select_upstream`] owns
//! the whole fallback ladder and hands back a connected upstream, so the
//! client's own reader/writer halves only ever have to be moved into a single
//! bridge call.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cipher::StreamCipher;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use tungstenite::Message;

use crate::config::{Config, MtProtoProxy, UpstreamTier};
use crate::crypto::{
    AesCtr256, ProtoTag, build_raw_ciphers, generate_client_handshake, generate_relay_init,
};
use crate::faketls::{
    TLS_MAX_RECORD_PAYLOAD, TLS_READ_HEADROOM, build_faketls_client_hello,
    drain_faketls_server_hello, read_tls_appdata, sign_faketls_client_hello, write_tls_appdata,
    write_tls_client_init,
};
use crate::inbound::mtproto::MtProto;
use crate::inbound::{self, CLIENT_READ_BUF_SIZE, ClientReader, ClientWriter, Session};
use crate::outbound::OutboundConnector;
use crate::pool::{CfTarget, CfTier, WsPool};
use crate::runtime::{AbortOnDrop, Runtime};
use crate::splitter::MsgSplitter;
use crate::ws_client::{
    CfDialOpts, CooldownMap, TgWsStream, WsAttempt, cf_record, connect_cf_worker,
    connect_cf_ws_for_dc_with_outbound_ordered, connect_ws_for_dc_with_outbound, media_tag,
};

type TcpReader = OwnedReadHalf;
type TcpWriter = OwnedWriteHalf;

/// Relay buffer size for reads from the *remote* side.
///
/// Deliberately small: it is allocated (and zeroed) per connection, so on the
/// routers and embedded boxes this proxy targets it dominates the
/// per-connection footprint.  16 KiB matches the cap the FakeTLS bridge has
/// always run at — a full TLS record — and costs only extra `read` syscalls,
/// since the per-byte work (AES-CTR, framing) is unchanged.
///
/// How many of these a connection holds depends on its path.  The default
/// WebSocket bridge holds none: `bridge_ws` reads downloads as owned frames
/// off the socket and only buffers the client direction.  `bridge_tcp` and the
/// plain relay hold one per direction.  So 200 concurrent connections went
/// from 12.5 MiB to 3.1 MiB on the WebSocket path, and from 25 MiB to 6.2 MiB
/// on the TCP fallback.
const RELAY_BUF_SIZE: usize = 16 * 1024;
/// A client direction's transport obfuscation; `None` for a plain transport.
struct ClientCipher(Option<AesCtr256>);

impl ClientCipher {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        if let Some(cipher) = &mut self.0 {
            cipher.apply_keystream(data);
        }
    }
}

struct BridgeCiphers {
    clt_dec: ClientCipher,
    clt_enc: ClientCipher,
    tg_enc: AesCtr256,
    tg_dec: AesCtr256,
}

// ─── Failure cooldowns ───────────────────────────────────────────────────────

/// Per-DC cooldown for the direct WebSocket path, keyed by `(dc, is_media)`.
/// Also carries the longer "all domains redirected" cooldown.
static WS_FAIL: CooldownMap<(u32, bool)> = CooldownMap::new();
/// Per-target-IP cooldown, keyed by the `--dc-ip` address that timed out.
///
/// Coarser than `WS_FAIL` on purpose.  `WS_FAIL` says "this DC's WebSocket is
/// unhappy, probe it with a short timeout"; this one says "TCP to this address
/// does not complete at all", which is what a DPI-blocked IP looks like and
/// does not change for hours.  Every DC sharing that address then skips the
/// direct path outright instead of each paying a connect timeout.
static IP_FAIL: CooldownMap<String> = CooldownMap::new();
/// Per-upstream cooldown for MTProto proxies, keyed by `host:port`.
static UPSTREAM_FAIL: CooldownMap<String> = CooldownMap::new();
/// Per-Worker cooldown for the Cloudflare Worker path.
static CF_WORKER_FAIL: CooldownMap<String> = CooldownMap::new();

fn upstream_key(host: &str, port: u16) -> String {
    format!("{}:{}", host, port)
}

// ─── Cooled-address probe ────────────────────────────────────────────────────

/// `--dc-ip` addresses with an [`IpProbe`] waiting on them.
static IP_PROBES: StdMutex<BTreeSet<String>> = StdMutex::new(BTreeSet::new());

/// Decides, off the client path, when a cooled `--dc-ip` address comes back.
///
/// Without it the cooldown simply ran out, and the next client to arrive
/// dialled the address on the full connect timeout.  On a box whose address
/// stays dark, that was one client an hour, on the dot, sitting through ten
/// seconds of silence that Telegram's own proxy check does not wait for
/// (#148).  So the entry is held for as long as a probe needs, and only the
/// probe ends it: an answer clears it, another timeout re-arms it.
///
/// A client's own direct connect still clears it as before — the "every
/// fallback failed" re-probe and the no-fallback path both dial regardless —
/// and a probe that finds its entry gone simply stops.
struct IpProbe {
    runtime: Arc<Runtime>,
    ip: String,
    dc: u32,
    is_media: bool,
    skip_tls_verify: bool,
    connect_timeout: Duration,
    cooldown: Duration,
}

/// Releases an address from [`IP_PROBES`] however its probe ends, including
/// the runtime dropping the task on shutdown — an embedder that restarts the
/// proxy in the same process would otherwise never probe that address again.
struct IpProbeGuard(String);

impl Drop for IpProbeGuard {
    fn drop(&mut self) {
        IP_PROBES.lock().unwrap().remove(&self.0);
    }
}

impl IpProbe {
    /// How long past the cooldown the entry is held: enough for one probe to
    /// finish, so a client arriving mid-probe still steps over the address.
    fn grace(&self) -> Duration {
        self.connect_timeout * 2
    }

    /// Start or extend the cooldown, and make sure a probe waits at its end.
    fn arm(self) {
        // `--ip-fail-cooldown 0` turns the skipping off; there is no window
        // for a probe to close.
        if self.cooldown.is_zero() {
            return;
        }

        IP_FAIL.set(self.ip.clone(), self.cooldown + self.grace());
        if !IP_PROBES.lock().unwrap().insert(self.ip.clone()) {
            return;
        }

        let guard = IpProbeGuard(self.ip.clone());
        tokio::spawn(async move {
            let _guard = guard;
            self.run().await;
        });
    }

    async fn run(self) {
        let media = media_tag(self.is_media);
        loop {
            tokio::time::sleep(self.cooldown).await;
            if !IP_FAIL.active(&self.ip) {
                return;
            }

            let attempt = tokio::time::timeout(
                self.grace(),
                connect_ws_for_dc_with_outbound(
                    &self.ip,
                    self.runtime.websocket_dc(self.dc),
                    self.is_media,
                    self.skip_tls_verify,
                    self.connect_timeout,
                    self.runtime.outbound(),
                    self.runtime.fronting_domain(),
                ),
            )
            .await;
            // Same verdict `direct_ws` reaches: only a connect that ran out
            // the clock says the address is still dark.
            let still_dark = attempt.map_or(true, |a| a.ws.is_none() && a.connect_timed_out);

            if !IP_FAIL.active(&self.ip) {
                return;
            }
            if !still_dark {
                IP_FAIL.clear(&self.ip);
                info!(
                    "DC{}{} background probe: {} answers again, cooldown cleared",
                    self.dc, media, self.ip
                );
                return;
            }

            IP_FAIL.set(self.ip.clone(), self.cooldown + self.grace());
            info!(
                "DC{}{} background probe: {} still times out, cooldown {}s",
                self.dc,
                media,
                self.ip,
                self.cooldown.as_secs()
            );
        }
    }
}

// ─── Cloudflare domain balancing ─────────────────────────────────────────────

/// Round-robin counter for CF domain balancing (`--cf-balance`).
static CF_BALANCE_COUNTER: AtomicUsize = AtomicUsize::new(0);
/// Round-robin counter for CF Worker domain balancing (`--cf-balance`).
static CF_WORKER_BALANCE_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn balance_offset(domains: &[String], enabled: bool, counter: &AtomicUsize) -> usize {
    let n = domains.len();
    if !enabled || n <= 1 {
        return 0;
    }

    counter.fetch_add(1, Ordering::Relaxed) % n
}

fn domain_order(domains: &[String], first: usize) -> impl Iterator<Item = &str> {
    (0..domains.len()).map(move |offset| domains[(first + offset) % domains.len()].as_str())
}

// ─── Client handler ──────────────────────────────────────────────────────────

/// Connect timeouts and failure cooldowns for one connection, resolved from
/// the CLI/env configuration.
struct Timeouts {
    ws_connect: Duration,
    ws_fail_probe: Duration,
    ws_fail_cooldown: Duration,
    ws_redirect_cooldown: Duration,
    ip_fail_cooldown: Duration,
    tcp_fallback: Duration,
    upstream_connect: Duration,
    upstream_fail_cooldown: Duration,
    cf_connect: Duration,
    cf_fail_cooldown: Duration,
}

impl Timeouts {
    fn from_config(config: &Config) -> Self {
        Self {
            ws_connect: Duration::from_secs(config.ws_connect_timeout),
            ws_fail_probe: Duration::from_secs(config.ws_fail_probe_timeout),
            ws_fail_cooldown: Duration::from_secs(config.ws_fail_cooldown),
            ws_redirect_cooldown: Duration::from_secs(config.ws_redirect_cooldown),
            ip_fail_cooldown: Duration::from_secs(config.ip_fail_cooldown),
            tcp_fallback: Duration::from_secs(config.tcp_fallback_timeout),
            upstream_connect: Duration::from_secs(config.upstream_connect_timeout),
            upstream_fail_cooldown: Duration::from_secs(config.upstream_fail_cooldown),
            cf_connect: Duration::from_secs(config.cf_connect_timeout),
            cf_fail_cooldown: Duration::from_secs(config.cf_fail_cooldown),
        }
    }
}

/// Handle one MTProto-listener client end-to-end.
///
/// `config` is shared rather than owned: it is read-only for the whole life of
/// the process, and cloning it per connection meant copying every secret and
/// domain list — with `--default-domains` that is a few dozen `String`s on the
/// accept path.
pub async fn handle_client(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
) {
    let runtime = Arc::clone(pool.runtime());
    handle_client_with_runtime(stream, peer, config, pool, runtime).await;
}

/// Same as [`handle_client`], but uses the supplied runtime context for shared
/// outbound routing and DC metadata.
pub async fn handle_client_with_runtime(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) {
    inbound::serve(&MtProto, stream, peer, config, pool, runtime).await;
}

/// Route and bridge a client whose inbound handshake is done.
pub(crate) fn serve_session(
    label: SocketAddr,
    mut session: Session,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) -> impl Future<Output = ()> + Send {
    // The routing ladder contains every TLS/WS fallback handshake, while only
    // one bridge branch survives for the session. Box the short-lived ladder,
    // then box only the bridge actually selected; otherwise Rust's async state
    // machine reserves space for their combined widest variants forever. Not
    // an `async fn`: its arguments, the session's ciphers among them, would
    // stay in the session's state machine after moving into the ladder.
    let idle_timeout = Duration::from_secs(config.client_idle_timeout);
    let activity = (!idle_timeout.is_zero()).then(|| session.track_activity());
    let ladder = Box::pin(select_bridge(label, session, config, pool, runtime));
    async move {
        let serve = async {
            if let Some(bridge) = ladder.await {
                bridge.await;
            }
        };
        if let Some(activity) = activity {
            tokio::select! {
                _ = serve => {}
                _ = activity.wait_for_idle(idle_timeout) => {
                    info!("[{}] session closed after {}s of inactivity", label, idle_timeout.as_secs());
                }
            }
        } else {
            serve.await;
        }
    }
}

// ─── Routing ─────────────────────────────────────────────────────────────────

async fn select_bridge(
    label: SocketAddr,
    mut session: Session,
    config: Arc<Config>,
    pool: Arc<WsPool>,
    runtime: Arc<Runtime>,
) -> Option<Pin<Box<dyn Future<Output = ()> + Send>>> {
    #[cfg(target_os = "linux")]
    let mut intercepted = session.intercepted.take();
    #[cfg(target_os = "linux")]
    let header_len = intercepted.as_ref().map_or(0, |client| client.header.len());
    #[cfg(target_os = "linux")]
    let mut tried_tcp = false;
    #[cfg(target_os = "linux")]
    if let Some(intercepted) = &mut intercepted {
        use crate::transparent::relay;

        let destination = intercepted.destination;
        let timeout = Duration::from_secs(config.tcp_fallback_timeout);
        let Some(transport) = &session.transport else {
            let allows_tcp = |is_media| {
                config
                    .forced_upstreams(is_media)
                    .is_none_or(|tiers| tiers.contains(&UpstreamTier::Tcp))
            };
            if !intercepted.dc_idx.map_or_else(
                || allows_tcp(false) && allows_tcp(true),
                |dc| allows_tcp(dc < 0),
            ) {
                return None;
            }
            session
                .reader
                .replay(std::mem::take(&mut intercepted.header), 0);
            return Some(Box::pin(relay::dial_and_relay(
                label,
                destination,
                session.reader,
                session.writer,
                runtime,
                timeout,
            )));
        };
        if config.forced_upstreams(transport.dc_idx < 0).is_none()
            && let Some(health) = &runtime.transparent
            && health.observe(destination, transport.dc_idx)
        {
            tried_tcp = true;
            let error =
                match relay::connect(destination, &runtime, timeout.min(Duration::from_secs(2)))
                    .await
                {
                    Ok(mut remote) => match relay::first_reply(
                        &mut remote,
                        &mut session.reader,
                        &mut intercepted.header,
                    )
                    .await
                    {
                        Ok((sent, first)) => {
                            debug!(%label, %destination, "using confirmed transparent TCP");
                            session
                                .reader
                                .replay(std::mem::take(&mut intercepted.header), sent);
                            return Some(Box::pin(relay::relay(
                                label,
                                destination,
                                session.reader,
                                session.writer,
                                remote,
                                sent,
                                first,
                            )));
                        }
                        Err(relay::FirstReplyError::ClientClosed) => return None,
                        Err(relay::FirstReplyError::Upstream(error)) => error,
                    },
                    Err(error) => std::io::Error::other(error),
                };
            health.tcp_failed(destination);
            info!(%label, %destination, %error, "transparent TCP failed before reply; trying the upstream ladder");
        }
    }

    let transport = session.transport.take()?;
    let dc_id = u32::from(transport.dc_idx.unsigned_abs());
    let is_media = transport.dc_idx < 0;
    debug!(
        "[{}] handshake ok: DC{}{} proto={:?}",
        label,
        dc_id,
        media_tag(is_media),
        transport.proto
    );

    let route = Route {
        label,
        config: &config,
        runtime: &runtime,
        pool: &pool,
        timeouts: Timeouts::from_config(&config),
        dc: dc_id,
        is_media,
        media: media_tag(is_media),
        dc_idx: transport.dc_idx,
        proto: transport.proto,
        #[cfg(target_os = "linux")]
        intercepted_tcp: intercepted
            .as_ref()
            .map(|session| (session.destination, tried_tcp)),
    };
    let flush_grace = route
        .timeouts
        .ws_connect
        .max(route.timeouts.cf_connect)
        .max(route.timeouts.upstream_connect);
    #[cfg(target_os = "linux")]
    let header = intercepted.map(|session| session.header);
    #[cfg(target_os = "linux")]
    let buffered = header
        .as_ref()
        .is_some_and(|bytes| bytes.len() > header_len);
    #[cfg(not(target_os = "linux"))]
    let buffered = false;
    let upstream = tokio::select! {
        upstream = select_upstream(&route, runtime.direct_dc_target(&config, dc_id)) => upstream?,
        _ = session.reader.wait_for_disconnect(flush_grace, buffered) => {
            debug!("[{}] DC{}{} client disconnected during upstream setup", label, dc_id, route.media);
            return None;
        }
    };

    #[cfg(target_os = "linux")]
    if let Some(bytes) = header {
        if let Upstream::TransparentTcp(destination) = upstream {
            session.reader.replay(bytes, 0);
            return Some(Box::pin(crate::transparent::relay::dial_and_relay(
                label,
                destination,
                session.reader,
                session.writer,
                Arc::clone(&runtime),
                route.timeouts.tcp_fallback,
            )));
        }
        if bytes.len() > header_len {
            session.reader.replay(bytes, header_len);
        }
    }

    // Whatever the inbound, the Telegram side is keyed the same way; built
    // after the ladder so these ciphers are not held across it.
    let relay_init = generate_relay_init(transport.proto, transport.dc_idx);
    let (tg_enc, tg_dec) = build_raw_ciphers(&relay_init);
    let (clt_dec, clt_enc) = match transport.obfuscation {
        Some((dec, enc)) => (Some(dec), Some(enc)),
        None => (None, None),
    };
    Some(bridge_selected(
        session.reader,
        session.writer,
        upstream,
        BridgeDispatch {
            label,
            relay_init,
            ciphers: BridgeCiphers {
                clt_dec: ClientCipher(clt_dec),
                clt_enc: ClientCipher(clt_enc),
                tg_enc,
                tg_dec,
            },
            proto: transport.proto,
            dc: dc_id,
            is_media,
            tcp_connect_timeout: route.timeouts.tcp_fallback,
            runtime: Arc::clone(&runtime),
        },
    ))
}

/// The upstream a connection was routed to, ready to be bridged.
// Every other layer (the pool, `WsConnectResult`, the bridges) moves
// `TgWsStream` unboxed; boxing it only here would add a heap allocation to the
// connect path for one move per connection.
#[allow(clippy::large_enum_variant)]
enum Upstream {
    H2(Arc<crate::cf_h2::Lane>),
    /// A WebSocket to Telegram — direct, via the Cloudflare proxy, or through
    /// a Cloudflare Worker tunnel.  See [`WsFraming`] for why the two are not
    /// interchangeable once bridged.
    Ws {
        ws: TgWsStream,
        framing: WsFraming,
    },
    /// An upstream MTProto proxy, plain or FakeTLS-wrapped.
    Mtproto(UpstreamConnection),
    /// Last resort: a direct TCP connection to this Telegram DC IP.
    Tcp(String),
    #[cfg(target_os = "linux")]
    TransparentTcp(SocketAddr),
}

struct BridgeDispatch {
    label: SocketAddr,
    relay_init: [u8; 64],
    ciphers: BridgeCiphers,
    proto: ProtoTag,
    dc: u32,
    is_media: bool,
    tcp_connect_timeout: Duration,
    runtime: Arc<Runtime>,
}

/// Erase the unselected bridge variants before the session-long await.
///
/// Returning one boxed trait object matters here: an `async` `match` reserves
/// enough state for its widest branch even though a connection uses exactly
/// one of them. This synchronous dispatch moves only the selected bridge into
/// its allocation, then drops the `Upstream` enum immediately.
fn bridge_selected(
    reader: ClientReader,
    writer: ClientWriter,
    upstream: Upstream,
    params: BridgeDispatch,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let BridgeDispatch {
        label,
        relay_init,
        ciphers,
        proto,
        dc,
        is_media,
        tcp_connect_timeout,
        runtime,
    } = params;

    match upstream {
        Upstream::H2(lane) => Box::pin(async move {
            let result = crate::cf_h2::bridge(
                reader,
                writer,
                lane,
                proto,
                ciphers.clt_dec.0,
                ciphers.clt_enc.0,
            )
            .await;
            info!(
                "[{}] DC{} media HTTP/2 session closed: {}",
                label,
                dc,
                result.err().as_deref().unwrap_or("finished")
            );
        }),
        Upstream::Ws { ws, framing } => Box::pin(bridge_ws(
            reader,
            writer,
            WsBridgeParams {
                label,
                ws,
                framing,
                relay_init,
                ciphers,
                proto,
                dc,
                is_media,
            },
        )),
        Upstream::Mtproto(conn) => {
            let BridgeCiphers {
                clt_dec, clt_enc, ..
            } = ciphers;

            Box::pin(bridge_relay(
                reader,
                writer,
                RelayParams {
                    label,
                    rem_reader: conn.reader,
                    rem_writer: conn.writer,
                    ciphers: BridgeCiphers {
                        clt_dec,
                        clt_enc,
                        tg_enc: conn.enc,
                        tg_dec: conn.dec,
                    },
                    faketls: conn.faketls,
                    dc,
                    is_media,
                },
            ))
        }
        Upstream::Tcp(dst) => Box::pin(async move {
            bridge_tcp(
                reader,
                writer,
                TcpBridgeParams {
                    label,
                    dst: &dst,
                    relay_init: &relay_init,
                    ciphers,
                    dc,
                    is_media,
                    connect_timeout: tcp_connect_timeout,
                    runtime,
                },
            )
            .await;
        }),
        #[cfg(target_os = "linux")]
        Upstream::TransparentTcp(_) => {
            unreachable!("transparent TCP relays the original transport")
        }
    }
}

/// How the client's byte stream has to be cut into WebSocket messages.
///
/// The two upstream kinds want opposite things, and getting it wrong only
/// shows up under load:
///
/// * Telegram's own `/apiws` endpoint (direct or fronted by the Cloudflare
///   proxy) treats every WebSocket message as exactly one MTProto packet, so
///   the stream must go through [`MsgSplitter`].
/// * A Cloudflare Worker is a raw TCP tunnel — it writes each message's
///   payload straight into the socket, so boundaries carry no meaning there.
///   Packet-aligning for it is not just pointless but harmful: Cloudflare
///   caps a WebSocket message at 1 MiB, and a media upload produces MTProto
///   packets well past that, which killed the connection mid-transfer
///   (Flowseal/tg-ws-proxy#1161, fixed upstream in v1.9.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WsFraming {
    /// One WebSocket message per MTProto packet.
    Packets,
    /// Opaque byte stream, chunked at whatever size reads off the client.
    Tunnel,
}

/// Everything the fallback ladder needs to route one client connection.
struct Route<'a> {
    label: SocketAddr,
    config: &'a Config,
    runtime: &'a Arc<Runtime>,
    pool: &'a Arc<WsPool>,
    timeouts: Timeouts,
    dc: u32,
    is_media: bool,
    /// Cached [`media_tag`] for this DC, used in every log line.
    media: &'static str,
    dc_idx: i16,
    proto: ProtoTag,
    #[cfg(target_os = "linux")]
    intercepted_tcp: Option<(SocketAddr, bool)>,
}

/// Walk the fallback ladder and return the upstream to bridge, or `None` when
/// the connection cannot be routed at all.
///
/// `target_ip` is the DC's `--dc-ip` override, if the user configured one.
/// Without it the direct WebSocket path is skipped entirely and the Python
/// reference's order is used (Worker, CF proxy, upstream proxies, then TCP).
async fn select_upstream(route: &Route<'_>, target_ip: Option<&str>) -> Option<Upstream> {
    // ── Pinned per-class ladder (--pinned-upstream / --pinned-media-upstream)
    // Replaces the default priority order wholesale, including --cf-priority:
    // the user asked for exactly these tiers in exactly this order.
    if let Some(tiers) = route.config.forced_upstreams(route.is_media) {
        return route.pinned_ladder(tiers, target_ip).await;
    }

    let Some(target_ip) = target_ip else {
        // Every log line already carries the DC, so the reason only has to say
        // what is missing.
        let reason = "no reachable --dc-ip target";
        let fallback = route.runtime.fallback_ip(route.dc);
        // A Worker can reach a custom DC even when this host has no IPv6 route.
        let Some(dst) = fallback.or_else(|| route.config.dc_target_ip(route.dc)) else {
            warn!(
                "[{}] DC{}{} {} — no fallback IP available",
                route.label, route.dc, route.media, reason
            );
            return None;
        };

        return route
            .fallback_chain(dst, reason)
            .await
            .or_else(|| fallback.and_then(|ip| route.tcp_fallback(ip, reason)));
    };

    // ── An IP that just timed out is stepped over ────────────────────────
    // A DPI-blocked DC IP does not come back within one connection's
    // lifetime, so re-probing it per connection only adds the connect
    // timeout to every single client — the delay that makes Telegram sit in
    // "Connecting..." forever.  Only worth skipping when there is somewhere
    // else to go; without a fallback the doomed attempt is still the only
    // path we have.
    let ip_cooling = IP_FAIL.active(target_ip) && route.has_fallback();
    if ip_cooling {
        let reason = "IP in cooldown";
        info!(
            "[{}] DC{}{} {} → skipping direct WS to {}",
            route.label, route.dc, route.media, reason, target_ip
        );

        // Stepped over, not written off: if every fallback is also gone the
        // address gets its chance back rather than leaving the client on the
        // raw-TCP path for the rest of the cooldown.  That is what makes the
        // cooldown self-healing — a direct connect is the only thing that
        // clears it, so something has to keep asking.
        if let Some(upstream) = route.fallback_chain(target_ip, reason).await {
            return Some(upstream);
        }

        info!(
            "[{}] DC{}{} every fallback failed → re-probing {}",
            route.label, route.dc, route.media, target_ip
        );
    }

    // ── Pool first, then a fresh WebSocket connect ───────────────────────
    if let Some(upstream) = route.direct_ws_tier(target_ip).await {
        return Some(upstream);
    }

    // WS failed (and is now in cooldown) — walk the rest of the ladder.
    let reason = "WS failed";
    if ip_cooling {
        // The re-probe above was the last thing left to try: every other tier
        // already failed on the way in, and nothing since then can have
        // revived them.
        return route.tcp_last_resort(target_ip, reason);
    }

    route
        .fallback_chain(target_ip, reason)
        .await
        .or_else(|| route.tcp_last_resort(target_ip, reason))
}

impl Route<'_> {
    /// The direct-WebSocket rung shared by both ladders: pool first, then a
    /// fresh connect (fronted from the first attempt when configured).
    async fn direct_ws_tier(&self, target_ip: &str) -> Option<Upstream> {
        let pooled = self
            .pool
            .get(
                self.dc,
                self.is_media,
                target_ip,
                self.config.skip_tls_verify,
                !IP_FAIL.active(target_ip),
            )
            .await;
        if let Some(ws) = pooled {
            info!(
                "[{}] DC{}{} → pool hit via {}",
                self.label, self.dc, self.media, target_ip
            );
            return Some(Upstream::Ws {
                ws,
                framing: WsFraming::Packets,
            });
        }

        self.direct_ws(target_ip).await.map(|ws| Upstream::Ws {
            ws,
            framing: WsFraming::Packets,
        })
    }

    /// Walk the user-pinned tier order (`--pinned-upstream` /
    /// `--pinned-media-upstream`) instead of the default ladder.
    ///
    /// Each tier runs with the same pool, cooldown and fronting behavior it
    /// has in the default ladder; the first tier that produces a connection
    /// wins.  A tier that is not configured — or not reachable, like `ws` for
    /// a DC without a `--dc-ip` target — is skipped with a debug line: a pin
    /// plus `--dc-ip` for only some DCs is an ordinary setup, and a warning
    /// per connection would only repeat what the banner's `Target DC IPs`
    /// already says (#160).  When every listed tier
    /// fails, the connection is dropped: pinning is opt-in, so tiers the user
    /// left out are not quietly re-added as fallbacks.
    ///
    /// A cooled `--dc-ip` address follows the default ladder's two-step rule
    /// here as well: the `ws` rung steps over it while a later rung can still
    /// connect, and comes back for it once every rung has failed — see the
    /// ip-cooling block of `select_upstream`, which the default ladder uses.
    ///
    /// The one departure from the default cooldown behavior is on the last
    /// tier that can still connect: the Worker and upstream-MTProto rungs
    /// dial through their cooldown there instead of skipping.  In the default
    /// ladder a cooldown only buys a faster step to the next rung, and the
    /// terminal TCP rung always attempts; a pin has no next rung, so
    /// respecting the skip would turn one transient failure into a
    /// cooldown-length outage with nothing left to clear it.
    async fn pinned_ladder(
        &self,
        tiers: &[UpstreamTier],
        target_ip: Option<&str>,
    ) -> Option<Upstream> {
        // A pinned ladder *replaces* the default one, so it has to carry the
        // same two rules about a cooled `--dc-ip` address that `select_upstream`
        // applies: step over it (otherwise every cold-pool client waits out
        // `--ws-connect-timeout`, twice — once per `kws` record), and come back
        // for it when every other pinned rung has failed.
        let mut cooled_ws = None;
        for (index, tier) in tiers.iter().enumerate() {
            let last_resort = !self.tier_attemptable_after(tiers, index + 1, target_ip);
            match tier {
                UpstreamTier::Ws => {
                    let Some(target_ip) = target_ip else {
                        debug!(
                            "[{}] DC{}{} pinned ws tier has no --dc-ip target, skipping",
                            self.label, self.dc, self.media
                        );
                        continue;
                    };
                    // Only worth skipping while a later rung can still connect;
                    // as the last rung this address is the client's only way
                    // out, and the doomed attempt beats dropping the client.
                    if !last_resort && IP_FAIL.active(target_ip) {
                        let reason = "IP in cooldown";
                        info!(
                            "[{}] DC{}{} {} → skipping direct WS to {}",
                            self.label, self.dc, self.media, reason, target_ip
                        );
                        cooled_ws = Some(target_ip);
                        continue;
                    }
                    if let Some(upstream) = self.direct_ws_tier(target_ip).await {
                        return Some(upstream);
                    }
                }
                UpstreamTier::Cfworker => {
                    let Some(dst) = self
                        .runtime
                        .fallback_ip(self.dc)
                        .or_else(|| self.config.dc_target_ip(self.dc))
                    else {
                        debug!(
                            "[{}] DC{}{} pinned cfworker tier has no destination IP, skipping",
                            self.label, self.dc, self.media
                        );
                        continue;
                    };
                    if let Some(ws) = self.cf_worker(dst, "pinned", last_resort).await {
                        return Some(Upstream::Ws {
                            ws,
                            framing: WsFraming::Tunnel,
                        });
                    }
                }
                UpstreamTier::Cfproxy => {
                    if let Some(upstream) = self.cf_proxy_tier("pinned").await {
                        return Some(upstream);
                    }
                }
                UpstreamTier::Mtproto => {
                    if let Some(conn) = self.upstream_proxies("pinned", last_resort).await {
                        return Some(Upstream::Mtproto(conn));
                    }
                }
                UpstreamTier::Tcp => {
                    let Some(dst) = self.runtime.fallback_ip(self.dc).or(target_ip) else {
                        debug!(
                            "[{}] DC{}{} pinned tcp tier has no fallback IP, skipping",
                            self.label, self.dc, self.media
                        );
                        continue;
                    };
                    return self.tcp_fallback(dst, "pinned");
                }
            }
        }

        // Stepped over, not written off: a direct connect is the only thing
        // that clears the cooldown, so something has to keep asking.  Every
        // pinned rung has now failed, which makes this the last chance — the
        // raw TCP rung the default ladder would leave the client on is not
        // reached from here, a pin dials exactly what it lists.
        if let Some(target_ip) = cooled_ws {
            info!(
                "[{}] DC{}{} every pinned fallback failed → re-probing {}",
                self.label, self.dc, self.media, target_ip
            );
            if let Some(upstream) = self.direct_ws_tier(target_ip).await {
                return Some(upstream);
            }
        }

        warn!(
            "[{}] DC{}{} every pinned upstream failed",
            self.label, self.dc, self.media
        );
        None
    }

    /// Whether any pinned tier after `from` can produce a connection at all.
    ///
    /// Mirrors the rungs' own skip conditions: `ws` needs a `--dc-ip` target,
    /// the Cloudflare and upstream rungs need their configuration, `tcp`
    /// needs any destination. This is what tells the cooldown-gated rungs
    /// whether they are the ladder's last resort.
    fn tier_attemptable_after(
        &self,
        tiers: &[UpstreamTier],
        from: usize,
        target_ip: Option<&str>,
    ) -> bool {
        tiers[from..].iter().any(|tier| match tier {
            UpstreamTier::Ws => target_ip.is_some(),
            UpstreamTier::Cfworker => !self.config.cf_worker_domains().is_empty(),
            UpstreamTier::Cfproxy => !self.config.cf_domains.is_empty(),
            UpstreamTier::Mtproto => !self.config.mtproto_proxies.is_empty(),
            UpstreamTier::Tcp => target_ip.is_some() || self.runtime.fallback_ip(self.dc).is_some(),
        })
    }

    /// The Cloudflare Worker → Cloudflare proxy → upstream MTProto ladder,
    /// shared by both entry points into the fallback chain.
    ///
    /// `dst` is the Telegram DC IP the Worker should open its TCP tunnel to.
    /// Returns `None` when every configured tier failed or was skipped.
    async fn fallback_chain(&self, dst: &str, reason: &str) -> Option<Upstream> {
        if let Some(upstream) = self.cf_tiers(dst, reason).await {
            return Some(upstream);
        }

        self.upstream_proxies(reason, false)
            .await
            .map(Upstream::Mtproto)
    }

    /// Both Cloudflare tiers in upstream's order: Worker tunnel first, then
    /// the Cloudflare proxy.
    ///
    /// Kept as one step so `--cf-priority` and the post-failure fallback walk
    /// the identical ladder — a Worker-only setup used to sit out
    /// `--cf-priority` entirely and pay the full direct-WS timeout on every
    /// connection before reaching its only working path.
    async fn cf_tiers(&self, dst: &str, reason: &str) -> Option<Upstream> {
        if let Some(ws) = self.cf_worker(dst, reason, false).await {
            return Some(Upstream::Ws {
                ws,
                framing: WsFraming::Tunnel,
            });
        }

        self.cf_proxy_tier(reason).await
    }

    /// Describe the connection the pool should re-open, off the one that just
    /// worked.
    ///
    /// Only one domain is carried over, not the whole candidate list: the
    /// spare is opened through a known-good route rather than re-walking the
    /// ladder in the background, and a domain that stops working simply stops
    /// refilling — the inline path still tries every candidate.
    ///
    /// Which one depends on `--cf-balance`.  Off, it is the domain that just
    /// answered, so the pool inherits the same preference order the inline
    /// path has.  On, pinning the pool to one domain would quietly undo the
    /// balancing — roughly every other connection is a pool hit — so the spare
    /// is opened through the next domain in the rotation instead.
    ///
    /// `domain` is what the pool dials as-is: the Worker's own hostname, or
    /// for the proxy tier the expanded `kws{N}` record.  The rotation holds
    /// bare `--cf-domain` zones, so a proxy-tier pick from it has to be
    /// expanded the same way the inline walk does — dialled bare, it hit the
    /// zone apex, which has no record, and every balanced spare failed (#161).
    ///
    /// `dst` is only meaningful for [`CfTier::Worker`] — the DC IP its tunnel
    /// opens onto.
    fn cf_target(
        &self,
        tier: CfTier,
        dst: &str,
        domain: &str,
        rotation: &[String],
        counter: &AtomicUsize,
    ) -> CfTarget {
        let next = self
            .config
            .cf_balance
            .then(|| domain_order(rotation, balance_offset(rotation, true, counter)).next())
            .flatten();
        let domain = match (next, tier) {
            (Some(zone), CfTier::Proxy) => cf_record(self.dc, zone),
            (Some(worker), CfTier::Worker) => worker.to_string(),
            (None, _) => domain.to_string(),
        };

        CfTarget {
            tier,
            dc: self.dc,
            is_media: self.is_media,
            dst: dst.to_string(),
            domain,
            skip_tls_verify: self.config.skip_tls_verify,
            connect_timeout: self.timeouts.cf_connect,
            disable_tls: self.config.cf_disable_tls,
        }
    }

    /// Whether anything other than the direct WebSocket path is configured.
    fn has_fallback(&self) -> bool {
        !self.config.cf_worker_domains().is_empty()
            || !self.config.cf_domains.is_empty()
            || !self.config.mtproto_proxies.is_empty()
    }

    /// Try every configured Cloudflare Worker tunnel in `--cf-balance` order.
    /// `force` dials through the per-domain failure cooldown — the pinned
    /// ladder's last resort, where a skip would drop the connection rather
    /// than reach a next rung.  The default ladder always passes `false`.
    async fn cf_worker(&self, dst: &str, reason: &str, force: bool) -> Option<TgWsStream> {
        let worker_domains = self.config.cf_worker_domains();
        if worker_domains.is_empty() {
            return None;
        }

        // `--dc-ip` says which address *this host* should dial; the Worker
        // dials from Cloudflare's network, where that choice carries no
        // weight and a stale override would just send the tunnel somewhere
        // dead. Upstream tg-ws-proxy likewise always tunnels to the built-in
        // DC address.
        let dst = self.runtime.fallback_ip(self.dc).unwrap_or(dst);

        if let Some((ws, domain)) = self
            .pool
            .cf_get(CfTier::Worker, self.dc, self.is_media)
            .await
        {
            info!(
                "[{}] DC{}{} {} → CF Worker pool hit ({})",
                self.label, self.dc, self.media, reason, domain
            );

            return Some(ws);
        }

        let first_worker = balance_offset(
            worker_domains,
            self.config.cf_balance,
            &CF_WORKER_BALANCE_COUNTER,
        );

        for worker_domain in domain_order(worker_domains, first_worker) {
            if !force && CF_WORKER_FAIL.active(worker_domain) {
                debug!(
                    "[{}] DC{}{} CF Worker {} in cooldown, skipping",
                    self.label, self.dc, self.media, worker_domain
                );
                continue;
            }

            debug!(
                "[{}] DC{}{} {} → trying CF Worker {} for {}",
                self.label, self.dc, self.media, reason, worker_domain, dst
            );

            let ws = connect_cf_worker(
                worker_domain,
                dst,
                self.dc,
                self.is_media,
                self.config.skip_tls_verify,
                self.timeouts.cf_connect,
                self.runtime.outbound(),
                CfDialOpts {
                    cf_ips: self.runtime.cf_ips(),
                    disable_tls: self.config.cf_disable_tls,
                    fail_cooldown: self.timeouts.cf_fail_cooldown,
                },
                Some(&self.runtime.worker_quotas),
            )
            .await;

            match ws {
                Some(ws) => {
                    CF_WORKER_FAIL.clear(worker_domain);
                    info!(
                        "[{}] DC{}{} {} → CF Worker connected ({})",
                        self.label, self.dc, self.media, reason, worker_domain
                    );
                    // This Worker answers, so it is worth holding a spare
                    // tunnel open for the client's next connection — Telegram
                    // opens a new one per media transfer, and each pays the
                    // handshake to Cloudflare *and* Cloudflare's own connect
                    // to the DC.
                    self.pool.cf_prefetch(self.cf_target(
                        CfTier::Worker,
                        dst,
                        worker_domain,
                        worker_domains,
                        &CF_WORKER_BALANCE_COUNTER,
                    ));

                    return Some(ws);
                }
                None if self.runtime.worker_quotas.active(worker_domain) => continue,
                None => {
                    CF_WORKER_FAIL.set(worker_domain.to_string(), self.timeouts.cf_fail_cooldown);
                    warn!(
                        "[{}] DC{}{} CF Worker {} failed, cooldown {}s",
                        self.label,
                        self.dc,
                        self.media,
                        worker_domain,
                        self.timeouts.cf_fail_cooldown.as_secs()
                    );
                }
            }
        }

        None
    }

    async fn cf_proxy_tier(&self, reason: &str) -> Option<Upstream> {
        #[cfg(target_os = "linux")]
        let ranked = self
            .runtime
            .transparent
            .as_ref()
            .and_then(|health| health.domains(self.dc_idx, self.config));
        #[cfg(not(target_os = "linux"))]
        let ranked: Option<Arc<[String]>> = None;
        let domains = ranked.as_deref().unwrap_or(&self.config.cf_domains);
        if self.is_media
            && !self.config.no_h2
            && !self.config.cf_disable_tls
            && self.runtime.fallback_ip(self.dc).is_some()
        {
            let first = balance_offset(domains, self.config.cf_balance, &CF_BALANCE_COUNTER);
            let attempt = async {
                for zone in domain_order(domains, first) {
                    let host = cf_record(self.dc, zone);
                    match self
                        .runtime
                        .h2
                        .open(
                            &host,
                            self.runtime,
                            self.config.skip_tls_verify,
                            self.timeouts.cf_connect,
                        )
                        .await
                    {
                        Ok(lane) => {
                            info!(
                                "[{}] DC{} media → CF HTTP/2 ({})",
                                self.label, self.dc, host
                            );
                            return Some(Upstream::H2(lane));
                        }
                        Err(error) => debug!("CF HTTP/2 {}: {}", host, error),
                    }
                }
                None
            };
            if let Ok(Some(upstream)) =
                tokio::time::timeout(self.timeouts.cf_connect, attempt).await
            {
                return Some(upstream);
            }
        }
        self.cf_proxy(reason, domains, ranked.as_ref())
            .await
            .map(|ws| Upstream::Ws {
                ws,
                framing: WsFraming::Packets,
            })
    }

    /// Try the configured Cloudflare proxy domains in `--cf-balance` order.
    ///
    /// Deliberately has no per-DC cooldown, matching upstream's
    /// `_cfproxy_fallback`, which retries every configured domain on every
    /// single connection with no failure memory at all.  A per-DC cooldown
    /// (removed) meant one flaky domain among many (e.g. with
    /// `--cf-balance`/`--default-domains`) blocked *all* of them for the whole
    /// cooldown window, forcing every connection in that window down into the
    /// fronting/TCP fallback instead.
    async fn cf_proxy(
        &self,
        reason: &str,
        domains: &[String],
        ranked: Option<&Arc<[String]>>,
    ) -> Option<TgWsStream> {
        if domains.is_empty() {
            return None;
        }

        let first_domain = balance_offset(domains, self.config.cf_balance, &CF_BALANCE_COUNTER);

        if let Some((ws, domain)) = self
            .pool
            .cf_get_for_order(
                CfTier::Proxy,
                self.dc,
                self.is_media,
                self.config.interception_port().is_some().then_some(domains),
            )
            .await
        {
            info!(
                "[{}] DC{}{} {} → CF proxy pool hit ({})",
                self.label, self.dc, self.media, reason, domain
            );

            return Some(ws);
        }

        debug!(
            "[{}] DC{}{} {} → trying CF proxy via {:?}",
            self.label, self.dc, self.media, reason, domains
        );

        let (ws, domain, _all_redirects) = connect_cf_ws_for_dc_with_outbound_ordered(
            self.dc,
            domains,
            self.is_media,
            self.config.skip_tls_verify,
            self.timeouts.cf_connect,
            self.runtime.outbound(),
            first_domain,
            CfDialOpts {
                cf_ips: self.runtime.cf_ips(),
                disable_tls: self.config.cf_disable_tls,
                fail_cooldown: self.timeouts.cf_fail_cooldown,
            },
            self.config.cf_http_fallback,
        )
        .await;

        if ws.is_some() {
            info!(
                "[{}] DC{}{} {} → CF proxy connected",
                self.label, self.dc, self.media, reason
            );
            if let Some(domain) = domain {
                let order = self
                    .config
                    .transparent
                    .then(|| ranked.cloned().unwrap_or_else(|| Arc::from(domains)));
                self.pool.cf_prefetch_for_order(
                    self.cf_target(CfTier::Proxy, "", &domain, domains, &CF_BALANCE_COUNTER),
                    order,
                );
            }
        } else {
            warn!(
                "[{}] DC{}{} CF proxy failed (all configured domains)",
                self.label, self.dc, self.media
            );
        }

        ws
    }

    /// Try each configured upstream MTProto proxy in order.
    ///
    /// A pinned last resort retries cooling proxies once every ready proxy has failed.
    async fn upstream_proxies(&self, reason: &str, force: bool) -> Option<UpstreamConnection> {
        let mut cooling = Vec::new();
        for upstream in &self.config.mtproto_proxies {
            let key = upstream_key(&upstream.host, upstream.port);
            if UPSTREAM_FAIL.active(key.as_str()) {
                if force {
                    cooling.push((upstream, key));
                } else {
                    debug!("[{}] upstream {} in cooldown, skipping", self.label, key);
                }
                continue;
            }
            if let Some(conn) = self.dial_upstream_proxy(upstream, key, reason).await {
                return Some(conn);
            }
        }
        for (upstream, key) in cooling {
            if let Some(conn) = self.dial_upstream_proxy(upstream, key, reason).await {
                return Some(conn);
            }
        }
        None
    }

    async fn dial_upstream_proxy(
        &self,
        upstream: &MtProtoProxy,
        key: String,
        reason: &str,
    ) -> Option<UpstreamConnection> {
        let conn = connect_mtproto_upstream(
            upstream,
            self.dc_idx,
            self.proto,
            self.timeouts.upstream_connect,
            self.runtime.outbound(),
        )
        .await;
        if let Some(conn) = &conn {
            UPSTREAM_FAIL.clear(key.as_str());
            info!(
                "[{}] DC{}{} {} → upstream {} MTProto {}",
                self.label,
                self.dc,
                self.media,
                reason,
                if conn.faketls { "FakeTLS" } else { "plain" },
                key
            );
        } else {
            warn!(
                "[{}] upstream {} failed, cooldown {}s",
                self.label,
                key,
                self.timeouts.upstream_fail_cooldown.as_secs()
            );
            UPSTREAM_FAIL.set(key, self.timeouts.upstream_fail_cooldown);
        }
        conn
    }

    /// Open a fresh direct WebSocket to `target_ip`, always fronted when
    /// `--fronting-domain` is set, and applying the per-DC cooldown on
    /// failure.
    async fn direct_ws(&self, target_ip: &str) -> Option<TgWsStream> {
        // `--fronting-domain` means the very first ClientHello carries the
        // fronted SNI. A reactive "front only after the direct SNI times out"
        // switch sends the real `telegram.org` SNI first, which networks that
        // RST it on sight never let through (#111) — so there is nothing left
        // to decide here: front when configured, otherwise don't.
        let fronting = self.runtime.fronting_domain();

        // A DC inside its own cooldown is probed on a much shorter clock, so
        // a timeout there says far less about the address than a full-budget
        // one does — see `cool_down_ip`.
        let probing = WS_FAIL.active(&(self.dc, self.is_media));
        let attempt = self.connect_ws(target_ip, fronting).await;

        if let Some(ws) = attempt.ws {
            WS_FAIL.clear(&(self.dc, self.is_media));
            IP_FAIL.clear(target_ip);
            match fronting {
                Some(domain) => info!(
                    "[{}] DC{}{} → WS connected via {} (fronted SNI {})",
                    self.label, self.dc, self.media, target_ip, domain
                ),
                None => info!(
                    "[{}] DC{}{} → WS connected via {}",
                    self.label, self.dc, self.media, target_ip
                ),
            }

            return Some(ws);
        }

        self.cool_down_ws(attempt.all_redirects);

        // Only a TCP connect that ran out the clock says the address itself is
        // unreachable.  A redirect, a refusal, or a handshake that stalled all
        // came from a host that is very much there, and taking it out of the
        // rotation for an hour on that basis would be wrong.
        if attempt.connect_timed_out && !probing {
            self.cool_down_ip(target_ip);
        }

        None
    }

    async fn connect_ws(&self, target_ip: &str, sni_override: Option<&str>) -> WsAttempt {
        // A DC still inside its failure cooldown is probed with a much shorter
        // timeout so a doomed attempt does not delay the fallback chain.
        let timeout = if WS_FAIL.active(&(self.dc, self.is_media)) {
            self.timeouts.ws_fail_probe
        } else {
            self.timeouts.ws_connect
        };

        connect_ws_for_dc_with_outbound(
            target_ip,
            self.runtime.websocket_dc(self.dc),
            self.is_media,
            self.config.skip_tls_verify,
            timeout,
            self.runtime.outbound(),
            sni_override,
        )
        .await
    }

    /// Back off from this DC's WebSocket path after a failed attempt.
    ///
    /// A cooldown rather than a permanent blacklist, so the proxy recovers
    /// automatically if WS becomes available again (e.g. after a network
    /// change or a Telegram-side redirect policy change).
    fn cool_down_ws(&self, all_redirects: bool) {
        let cooldown = if all_redirects {
            self.timeouts.ws_redirect_cooldown
        } else {
            self.timeouts.ws_fail_cooldown
        };
        WS_FAIL.set((self.dc, self.is_media), cooldown);

        if all_redirects {
            warn!(
                "[{}] DC{}{} WS cooldown {}s (all domains returned redirect)",
                self.label,
                self.dc,
                self.media,
                cooldown.as_secs()
            );
        } else {
            info!(
                "[{}] DC{}{} WS cooldown {}s",
                self.label,
                self.dc,
                self.media,
                cooldown.as_secs()
            );
        }
    }

    /// Back off from a target IP whose TCP connect timed out, leaving an
    /// [`IpProbe`] to decide when it comes back.
    ///
    /// Recorded even with no fallback tier configured, where nothing will skip
    /// the address: the pool reads the same cooldown to stop pre-connecting
    /// into a hole, which is worth doing either way.  [`select_upstream`] is
    /// where the skipping decision — the part that does need a fallback — is
    /// made.
    fn cool_down_ip(&self, target_ip: &str) {
        IpProbe {
            runtime: Arc::clone(self.runtime),
            ip: target_ip.to_string(),
            dc: self.dc,
            is_media: self.is_media,
            skip_tls_verify: self.config.skip_tls_verify,
            connect_timeout: self.timeouts.ws_connect,
            cooldown: self.timeouts.ip_fail_cooldown,
        }
        .arm();
        info!(
            "[{}] DC{}{} TCP to {} timed out, cooldown {}s",
            self.label,
            self.dc,
            self.media,
            target_ip,
            self.timeouts.ip_fail_cooldown.as_secs()
        );
    }

    /// Raw TCP to the DC, once every tunnelled tier is out.
    ///
    /// Prefers the built-in DC address over the `--dc-ip` override: this is
    /// only reached after that override failed, and on the paths that get here
    /// it failed by timing out — the one signal that says the address itself
    /// is unreachable.
    fn tcp_last_resort(&self, target_ip: &str, reason: &str) -> Option<Upstream> {
        let dst = self.runtime.fallback_ip(self.dc).unwrap_or(target_ip);

        self.tcp_fallback(dst, reason)
    }

    fn tcp_fallback(&self, dst: &str, reason: &str) -> Option<Upstream> {
        #[cfg(target_os = "linux")]
        if let Some((destination, already_tried)) = self.intercepted_tcp {
            if already_tried {
                return None;
            }
            info!(
                "[{}] DC{}{} {} → transparent TCP {}",
                self.label, self.dc, self.media, reason, destination
            );
            return Some(Upstream::TransparentTcp(destination));
        }
        info!(
            "[{}] DC{}{} {} → TCP fallback {}:443",
            self.label, self.dc, self.media, reason, dst
        );

        Some(Upstream::Tcp(dst.to_string()))
    }
}

// ─── WebSocket bridge ────────────────────────────────────────────────────────

/// Run a bidirectional re-encrypted bridge between the client (TCP) and
/// Telegram (WebSocket).
///
/// ```text
/// client  →  clt_dec  →  split + tg_enc  →  WebSocket frames  →  Telegram
/// Telegram  →  WS frame  →  tg_dec  →  plaintext  →  clt_enc  →  client TCP
/// ```
struct WsBridgeParams {
    label: SocketAddr,
    ws: TgWsStream,
    framing: WsFraming,
    relay_init: [u8; 64],
    ciphers: BridgeCiphers,
    proto: ProtoTag,
    dc: u32,
    is_media: bool,
}

async fn bridge_ws(reader: ClientReader, writer: ClientWriter, params: WsBridgeParams) {
    let WsBridgeParams {
        label,
        ws,
        framing,
        relay_init,
        ciphers,
        proto,
        dc,
        is_media,
    } = params;

    let BridgeCiphers {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ciphers;
    let mut splitter = (framing == WsFraming::Packets).then(|| MsgSplitter::new(proto));

    // Split the WebSocket stream into sink (send) and source (recv).
    let (mut ws_sink, mut ws_source) = ws.split();

    let start = Instant::now();
    let bytes_up = Arc::new(StdMutex::new(0));
    let mut bytes_down = 0;

    let upload = tokio::spawn({
        let mut bytes = UploadCounter::new(Arc::clone(&bytes_up));
        async move {
            // Keep every sink operation in this direction so upload and download
            // can be polled independently by `join_bridge`.
            if let Err(e) = ws_sink.send(Message::Binary(relay_init.to_vec())).await {
                warn!("[{}] failed to send relay init: {}", label, e);
                return;
            }

            let mut reader = reader;
            let mut buf = vec![0u8; CLIENT_READ_BUF_SIZE];

            loop {
                let n = match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let chunk = &mut buf[..n];

                // Packet framing needs the plaintext header. The splitter
                // encrypts each consumed slice in stream order afterwards.
                clt_dec.apply_keystream(chunk);

                let sent = match splitter.as_mut() {
                    // Split into MTProto packets and send as separate WS frames.
                    Some(splitter) => {
                        let mut sent = true;
                        for part in splitter.split_and_encrypt(chunk, &mut tg_enc) {
                            if ws_sink.send(Message::Binary(part)).await.is_err() {
                                sent = false;
                                break;
                            }
                        }
                        sent
                    }
                    // Tunnel: forward the read as one frame.  A client read is
                    // bounded by `CLIENT_READ_BUF_SIZE`, far under Cloudflare's
                    // 1 MiB message cap, so it needs no further chunking — and
                    // no intermediate `Vec` of parts either.
                    None => {
                        tg_enc.apply_keystream(chunk);
                        ws_sink.send(Message::Binary(chunk.to_vec())).await.is_ok()
                    }
                };

                if !sent {
                    return;
                }

                bytes.add(n);
            }

            // Flush any partial last packet.
            for part in splitter
                .as_mut()
                .map(MsgSplitter::flush)
                .unwrap_or_default()
            {
                let _ = ws_sink.send(Message::Binary(part)).await;
            }

            // Close the WS sink so Telegram knows we are done and the download
            // direction (ws_source) receives the close frame and terminates
            // promptly instead of waiting indefinitely.
            let _ = ws_sink.close().await;
        }
    });

    let download = async {
        let mut writer = writer;

        loop {
            // Use the source half of the split WS stream.
            let data = match ws_source.next().await {
                Some(Ok(Message::Binary(b))) => b,
                Some(Ok(Message::Text(t))) => t.into_bytes(),
                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                _ => break,
            };
            let mut data = data;

            // Decrypt from Telegram, then re-encrypt for client.
            tg_dec.apply_keystream(&mut data);
            clt_enc.apply_keystream(&mut data);

            if writer.write_all(&data).await.is_err() {
                break;
            }

            bytes_down += data.len() as u64;
        }
    };

    let closed_by = join_bridge(upload, download).await;
    let bytes_up = *bytes_up.lock().unwrap();

    log_session_closed(
        label, dc, is_media, "WS", closed_by, bytes_up, bytes_down, start,
    );
}

// ─── Upstream MTProto proxy connection ───────────────────────────────────────

/// A connected upstream MTProto proxy, ready to be bridged.
pub(crate) struct UpstreamConnection {
    pub(crate) reader: TcpReader,
    pub(crate) writer: TcpWriter,
    /// Encrypts data we send to the upstream proxy.
    pub(crate) enc: AesCtr256,
    /// Decrypts data we receive from the upstream proxy.
    pub(crate) dec: AesCtr256,
    /// Whether the session is wrapped in TLS Application Data records
    /// (`0xee` FakeTLS secrets) rather than sent as raw obfuscated TCP.
    pub(crate) faketls: bool,
}

/// Connect to an upstream MTProto proxy and perform the client handshake.
///
/// - `0xdd` or plain 16-byte secrets: standard obfuscated TCP.
/// - `0xee` secrets (≥17 bytes): FakeTLS — sends a TLS ClientHello with HMAC
///   authentication, drains the server's fake handshake, then sends the 64-byte
///   MTProto init inside a TLS Application Data record.
pub(crate) async fn connect_mtproto_upstream(
    proxy: &MtProtoProxy,
    dc_idx: i16,
    proto: ProtoTag,
    timeout: Duration,
    outbound: &OutboundConnector,
) -> Option<UpstreamConnection> {
    let host = &proxy.host;
    let port = proxy.port;
    let key_bytes = proxy.secret_key();

    // ── TCP connect ───────────────────────────────────────────────────────
    let stream = match outbound.connect(host, port, timeout).await {
        Ok(s) => s,
        Err(e) => {
            warn!("[upstream] {}:{} connect error: {}", host, port, e);
            return None;
        }
    };
    let _ = stream.set_nodelay(true);

    let (handshake, enc, dec) = generate_client_handshake(key_bytes, dc_idx, proto);
    let (mut reader, mut writer) = stream.into_split();

    let Some(hostname) = proxy.faketls_hostname() else {
        // ── Plain MTProto path ────────────────────────────────────────────
        if let Err(e) = writer.write_all(&handshake).await {
            warn!("[upstream] {}:{} send handshake error: {}", host, port, e);
            return None;
        }

        return Some(UpstreamConnection {
            reader,
            writer,
            enc,
            dec,
            faketls: false,
        });
    };

    // ── FakeTLS path ──────────────────────────────────────────────────────
    // Build the ClientHello with HMAC authentication.
    let mut client_hello = build_faketls_client_hello(hostname);
    sign_faketls_client_hello(&mut client_hello, key_bytes);

    if let Err(e) = writer.write_all(&client_hello).await {
        warn!(
            "[upstream] {}:{} FakeTLS send ClientHello error: {}",
            host, port, e
        );
        return None;
    }

    // Drain the server's fake TLS handshake response.
    if !matches!(
        tokio::time::timeout(timeout, drain_faketls_server_hello(&mut reader)).await,
        Ok(true)
    ) {
        warn!(
            "[upstream] {}:{} FakeTLS server handshake failed",
            host, port
        );
        return None;
    }

    if let Err(e) = write_tls_client_init(&mut writer, &handshake).await {
        warn!(
            "[upstream] {}:{} FakeTLS send MTProto init error: {}",
            host, port, e
        );
        return None;
    }

    Some(UpstreamConnection {
        reader,
        writer,
        enc,
        dec,
        faketls: true,
    })
}

// ─── Upstream MTProto relay bridge ───────────────────────────────────────────

/// Bidirectional bridge between the client (TCP) and an upstream MTProto proxy
/// (TCP).  The upstream proxy handles the onward Telegram connection.
///
/// With `faketls` set, traffic to and from the upstream is additionally
/// wrapped in TLS Application Data records (`\x17\x03\x03` + 2-byte
/// big-endian length + payload).  The AES-CTR re-encryption operates on the
/// payload inside those records, exactly as in the plain case.
///
/// `ciphers.tg_enc` / `ciphers.tg_dec` must already be set to the upstream
/// session ciphers returned by [`connect_mtproto_upstream`].  No relay init is
/// sent here — the client handshake was the only setup packet.
struct RelayParams {
    label: SocketAddr,
    rem_reader: TcpReader,
    rem_writer: TcpWriter,
    ciphers: BridgeCiphers,
    faketls: bool,
    dc: u32,
    is_media: bool,
}

async fn bridge_relay(reader: ClientReader, writer: ClientWriter, params: RelayParams) {
    let RelayParams {
        label,
        rem_reader,
        rem_writer,
        ciphers,
        faketls,
        dc,
        is_media,
    } = params;

    let BridgeCiphers {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ciphers;

    let start = Instant::now();
    let bytes_up = Arc::new(StdMutex::new(0));
    let mut bytes_down = 0;

    // ── Upload: client → upstream ────────────────────────────────────────
    let upload = tokio::spawn({
        let mut bytes = UploadCounter::new(Arc::clone(&bytes_up));

        async move {
            let mut reader = reader;
            let mut rem_writer = rem_writer;
            // Sized for the client side; `write_tls_appdata` re-chunks to the TLS
            // record limit on its way out, so a larger read is safe.
            let mut buf = vec![0u8; CLIENT_READ_BUF_SIZE];

            loop {
                let n = match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let chunk = &mut buf[..n];
                clt_dec.apply_keystream(chunk);
                tg_enc.apply_keystream(chunk);

                let written = if faketls {
                    write_tls_appdata(&mut rem_writer, chunk).await
                } else {
                    rem_writer.write_all(chunk).await
                };
                if written.is_err() {
                    break;
                }

                bytes.add(n);
            }
        }
    });

    // ── Download: upstream → client ──────────────────────────────────────
    let download = async {
        let mut rem_reader = rem_reader;
        let mut writer = writer;
        // In FakeTLS mode this must fit a whole record: `read_tls_appdata`
        // reports one that does not as `Ok(0)`, which the loop below cannot
        // tell from a clean EOF.
        let mut buf = vec![
            0u8;
            if faketls {
                TLS_MAX_RECORD_PAYLOAD + TLS_READ_HEADROOM
            } else {
                RELAY_BUF_SIZE
            }
        ];

        loop {
            let read = if faketls {
                read_tls_appdata(&mut rem_reader, &mut buf).await
            } else {
                rem_reader.read(&mut buf).await
            };
            let n = match read {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };

            let chunk = &mut buf[..n];
            tg_dec.apply_keystream(chunk);
            clt_enc.apply_keystream(chunk);

            if writer.write_all(chunk).await.is_err() {
                break;
            }

            bytes_down += n as u64;
        }
    };

    let closed_by = join_bridge(upload, download).await;
    let bytes_up = *bytes_up.lock().unwrap();

    let kind = if faketls {
        "upstream FakeTLS"
    } else {
        "upstream"
    };
    log_session_closed(
        label, dc, is_media, kind, closed_by, bytes_up, bytes_down, start,
    );
}

// ─── TCP fallback bridge ─────────────────────────────────────────────────────

/// Connect directly to `dst:443` and bridge the re-encrypted streams.
///
/// Logs a session-close line on return (matching the `bridge_ws` format).
struct TcpBridgeParams<'a> {
    label: SocketAddr,
    dst: &'a str,
    relay_init: &'a [u8; 64],
    ciphers: BridgeCiphers,
    dc: u32,
    is_media: bool,
    connect_timeout: Duration,
    runtime: Arc<Runtime>,
}

async fn bridge_tcp(
    mut reader: ClientReader,
    mut writer: ClientWriter,
    params: TcpBridgeParams<'_>,
) {
    let TcpBridgeParams {
        label,
        dst,
        relay_init,
        ciphers,
        dc,
        is_media,
        connect_timeout,
        runtime,
    } = params;

    let remote = tokio::select! {
        result = runtime.outbound().connect(dst, 443, connect_timeout) => match result {
            Ok(stream) => stream,
            Err(e) => {
                warn!("[{}] TCP fallback connect failed: {}", label, e);
                return;
            }
        },
        _ = reader.wait_for_disconnect(connect_timeout, false) => return,
    };

    let _ = remote.set_nodelay(true);
    let (mut rem_reader, mut rem_writer) = remote.into_split();

    // Send relay init to the remote Telegram server.
    if let Err(e) = rem_writer.write_all(relay_init).await {
        warn!("[{}] TCP fallback: send relay init failed: {}", label, e);
        return;
    }

    let BridgeCiphers {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = ciphers;

    let start = Instant::now();
    let bytes_up = Arc::new(StdMutex::new(0));
    let mut bytes_down = 0;

    let upload = tokio::spawn({
        let mut bytes = UploadCounter::new(Arc::clone(&bytes_up));

        async move {
            let mut buf = vec![0u8; CLIENT_READ_BUF_SIZE];

            loop {
                let n = match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let chunk = &mut buf[..n];

                clt_dec.apply_keystream(chunk);
                tg_enc.apply_keystream(chunk);

                if rem_writer.write_all(chunk).await.is_err() {
                    break;
                }

                bytes.add(n);
            }
        }
    });

    let download = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];

        loop {
            let n = match rem_reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let chunk = &mut buf[..n];

            tg_dec.apply_keystream(chunk);
            clt_enc.apply_keystream(chunk);

            if writer.write_all(chunk).await.is_err() {
                break;
            }

            bytes_down += n as u64;
        }
    };

    let closed_by = join_bridge(upload, download).await;
    let bytes_up = *bytes_up.lock().unwrap();

    log_session_closed(
        label, dc, is_media, "TCP", closed_by, bytes_up, bytes_down, start,
    );
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Wait for whichever bridge direction finishes first, then drop the other.
///
/// Download is polled by the existing client task; only upload needs a spawned
/// task. When either side closes, the other future is cancelled immediately.
/// Joining both directions instead left zombie connections behind that
/// exhausted the file-descriptor limit.
///
async fn join_bridge<D>(upload: JoinHandle<()>, download: D) -> ClosedBy
where
    D: Future<Output = ()>,
{
    let mut upload = AbortOnDrop(upload);
    tokio::pin!(download);

    tokio::select! {
        _ = &mut upload.0 => {
            // The upload direction only ends when the client stops sending.
            ClosedBy::Client
        }
        _ = &mut download => {
            upload.0.abort();
            let _ = (&mut upload.0).await;
            ClosedBy::Upstream
        }
    }
}

/// Which side ended a bridged session.
///
/// Each direction runs until *its* source stops, so whichever task finishes
/// first names the side that hung up. Worth logging: a session that closes
/// with no bytes in either direction looks identical either way, and telling
/// "the client walked away while we were still connecting" apart from
/// "Telegram dropped us straight after the handshake" is the difference
/// between a client-side timeout and a broken upstream.
#[derive(Clone, Copy)]
enum ClosedBy {
    Client,
    Upstream,
}

impl ClosedBy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Upstream => "upstream",
        }
    }
}

struct UploadCounter {
    shared: Arc<StdMutex<u64>>,
    bytes: u64,
}

impl UploadCounter {
    fn new(shared: Arc<StdMutex<u64>>) -> Self {
        Self { shared, bytes: 0 }
    }

    fn add(&mut self, n: usize) {
        self.bytes += n as u64;
    }
}

impl Drop for UploadCounter {
    fn drop(&mut self) {
        *self.shared.lock().unwrap() = self.bytes;
    }
}

#[allow(clippy::too_many_arguments)]
fn log_session_closed(
    label: SocketAddr,
    dc: u32,
    is_media: bool,
    kind: &str,
    closed_by: ClosedBy,
    bytes_up: u64,
    bytes_down: u64,
    start: Instant,
) {
    info!(
        "[{}] DC{}{} {} session closed by {}: ↑{}  ↓{}  {:.1}s",
        label,
        dc,
        media_tag(is_media),
        kind,
        closed_by.as_str(),
        human_bytes(bytes_up),
        human_bytes(bytes_down),
        start.elapsed().as_secs_f32()
    );
}

pub fn split_mtproto_init_and_pending(data: &[u8]) -> Option<([u8; 64], Vec<u8>)> {
    if data.len() < 64 {
        return None;
    }

    let mut handshake_buf = [0u8; 64];
    handshake_buf.copy_from_slice(&data[..64]);

    Some((handshake_buf, data[64..].to_vec()))
}

fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];

    let mut v = n as f64;
    for unit in UNITS {
        if v < 1024.0 {
            return format!("{:.1}{}", v, unit);
        }
        v /= 1024.0;
    }

    format!("{:.1}PB", v)
}

#[cfg(test)]
mod tests;
