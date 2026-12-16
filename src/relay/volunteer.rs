//! Volunteer traffic bypasses the client's routing ladder entirely: following a
//! relay tier here would allow cycles. The two directions spend a single
//! bandwidth and daily budget, shared by every inbound connection.
use super::*;
use super::{
    directory::Directory,
    transport::{Acceptor, Channel},
};
use crate::inbound::{ClientActivity, Inbound, Link, Reject, Session};
use crate::ws_client::{self, CfDialOpts, TgWsStream};
use crate::{config::Config, runtime::Runtime};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};
use tungstenite::Message;

struct Usage {
    day: u64,
    used: u64,
    reserved: u64,
    next: Instant,
}
struct Budget {
    limit: u64,
    bytes_sec: u64,
    usage: Mutex<Usage>,
    file: std::path::PathBuf,
}
impl Budget {
    fn new(config: &Config, path: &Path) -> io::Result<Self> {
        let day = now() / 86400;
        let file = path.join("usage.json");
        let limit = config.relay_daily_limit;
        let used = if limit > 0 && file.try_exists()? {
            let (date, n): (u64, u64) = serde_json::from_slice(&fs::read(&file)?)?;
            if date == day { n } else { 0 }
        } else {
            0
        };
        Ok(Self {
            limit,
            bytes_sec: u64::from(config.relay_bandwidth) * 125000,
            usage: Mutex::new(Usage {
                day,
                used,
                reserved: used,
                next: Instant::now(),
            }),
            file,
        })
    }
    async fn available(&self) -> bool {
        let u = self.usage.lock().await;
        self.limit == 0 || u.day != now() / 86400 || u.used < self.limit
    }
    async fn spend(&self, n: usize) -> io::Result<usize> {
        let mut u = self.usage.lock().await;
        let day = now() / 86400;
        if u.day != day {
            u.day = day;
            u.used = 0;
            u.reserved = 0;
        }
        let mut n = n as u64;
        if self.limit != 0 {
            n = n.min(self.limit.saturating_sub(u.used));
            require(n > 0, "daily quota exhausted")?;
            if u.used + n > u.reserved {
                // Reserve in advance so a crash cannot reset the counter.
                let reserve = u.used.saturating_add(1 << 20).min(self.limit);
                let file = self.file.clone();
                tokio::task::spawn_blocking(move || {
                    let tmp = file.with_extension(format!("tmp-{}", rand::random::<u64>()));
                    private_write(&tmp, &serde_json::to_vec(&(day, reserve))?)?;
                    fs::rename(tmp, file)
                })
                .await
                .map_err(io::Error::other)??;
                u.reserved = reserve;
            }
            u.used += n;
        }
        let start = u.next.max(Instant::now());
        u.next = start + Duration::from_nanos((n * 1_000_000_000).div_ceil(self.bytes_sec));
        drop(u);
        sleep_until(start).await;
        Ok(n as usize)
    }
}

pub(crate) struct Volunteer {
    identity: Identity,
    node: Node,
    acceptor: Acceptor,
    budget: Budget,
    slots: Arc<Semaphore>,
    directory: Arc<Directory>,
    workers: Vec<String>,
    balance: bool,
    offset: std::sync::atomic::AtomicUsize,
}
impl Volunteer {
    pub fn new(cfg: &Config, dir: Arc<Directory>, addr: SocketAddr) -> io::Result<Arc<Self>> {
        let path = state_dir();
        fs::create_dir_all(&path)?;
        let identity = Identity::load_or_create(&path.join("node.pk8"))?;
        let sni = if cfg.relay_faketls_sni.is_empty() {
            DEFAULT_SNI.iter().map(|s| s.to_string()).collect()
        } else {
            cfg.relay_faketls_sni.clone()
        };
        let workers = cfg.cf_worker_domains().to_vec();
        require(
            cfg.relay_egress.iter().enumerate().all(|(i, e)| {
                !cfg.relay_egress[..i].contains(e)
                    && (*e != Egress::DefaultDomains || i + 1 == cfg.relay_egress.len())
            }),
            "--relay-egress must list each exit once with default-domains last",
        )?;
        let mut exits = Vec::new();
        for egress in &cfg.relay_egress {
            match egress {
                Egress::Direct => exits.push(Exit::Direct),
                Egress::Cfworker => {
                    require(
                        !workers.is_empty(),
                        "--relay-egress cfworker requires --cf-worker-domain",
                    )?;
                    exits.push(Exit::Worker);
                }
                Egress::DefaultDomains => {
                    let mut zones = crate::default_domains::fallback_domains();
                    require(!zones.is_empty(), "empty community allowlist")?;
                    let offset = usize::from(identity.public()[0]) % zones.len();
                    zones.rotate_left(offset);
                    exits.extend(zones.into_iter().map(Exit::Community));
                }
            }
        }
        let mut node = Node {
            exits,
            id: identity.public(),
            port: addr.port(),
            tls: [0; 32],
            noise: [0; 32],
            hello: rand::random(),
            sni,
        };
        require(
            node.valid(),
            "expected a nonzero relay port and up to 8 valid SNI names",
        )?;
        let acceptor = Acceptor::new(&mut node)?;
        Ok(Arc::new(Self {
            identity,
            node,
            acceptor,
            budget: Budget::new(cfg, &path)?,
            slots: Arc::new(Semaphore::new(cfg.relay_max_connections.into())),
            directory: dir,
            workers,
            balance: cfg.cf_balance,
            offset: Default::default(),
        }))
    }
    pub fn permit(&self) -> Option<OwnedSemaphorePermit> {
        self.slots.clone().try_acquire_owned().ok()
    }
    async fn announce(&self, runtime: &Runtime) -> io::Result<()> {
        let free = if self.budget.available().await {
            self.slots.available_permits() as u16
        } else {
            0
        };
        let msg = Announce {
            node: self.node.clone(),
            free,
            time: now(),
            network: self.directory.snapshot()?.coordinator,
        };
        let signed = self.identity.sign("heartbeat", &msg)?;
        let _: bool = self
            .directory
            .post(runtime.outbound(), "/v1/heartbeat", &signed)
            .await?;
        Ok(())
    }
    pub async fn run(self: Arc<Self>, runtime: Arc<Runtime>) {
        loop {
            if let Err(e) = self.announce(&runtime).await {
                tracing::warn!("Relay registration failed: {e}");
            }
            tokio::time::sleep(Duration::from_secs(HEARTBEAT)).await;
        }
    }
}

pub(crate) struct Listener;
impl Inbound for Listener {
    const NAME: &'static str = "Volunteer";
    fn links(&self, _: SocketAddr, _: &Config) -> Vec<Link> {
        Vec::new()
    }
    async fn handshake(
        &self,
        tcp: TcpStream,
        _: SocketAddr,
        _: &Config,
        runtime: &Runtime,
    ) -> Result<Session, Reject> {
        let v = runtime.volunteer.as_ref().ok_or(Reject::Close)?;
        if !v.budget.available().await {
            return Err(Reject::Close);
        }
        let (mut channel, mode) = Box::pin(v.acceptor.accept(tcp, &v.node))
            .await
            .map_err(|_| Reject::Close)?;
        let authority = v
            .directory
            .snapshot()
            .map_err(|_| Reject::Close)?
            .coordinator;
        let (dc, exit) = transport::authenticate(&mut channel, mode, &v.node, &authority)
            .await
            .map_err(|_| Reject::Close)?;
        Ok(Session::Volunteer(Tunnel { channel, dc, exit }))
    }
}
pub(crate) struct Tunnel {
    channel: Channel,
    dc: i16,
    exit: Exit,
}
impl Tunnel {
    pub async fn serve(mut self, runtime: Arc<Runtime>) -> io::Result<()> {
        let v = runtime.volunteer.as_ref().ok_or_else(|| bad("no relay"))?;
        self.channel.write_u8(1).await?;
        self.channel.flush().await?;
        let name = self.exit.domain(self.dc);
        let hello = read_hello(&mut self.channel, &name, &v.budget).await?;
        // Raw MTProto fallback IPs need not serve HTTPS. Use the same built-in
        // WS overrides as the local proxy and the official WS names elsewhere.
        let target = match self.exit {
            Exit::Community(_) => name.as_str(),
            _ => crate::config::websocket_target(self.dc.unsigned_abs().into()).unwrap_or(&name),
        };
        #[cfg(all(feature = "relay-lab", debug_assertions))]
        let target = match std::env::var("TG_RELAY_LAB_MOCK").as_deref() {
            Ok("1") => "172.30.99.10",
            Ok("broken") => "172.30.99.11",
            _ => target,
        };
        let activity = ClientActivity::new();
        let mut dc = match self.exit {
            Exit::Worker => {
                let ws = tokio::time::timeout(
                    Duration::from_secs(4),
                    v.worker(&runtime, self.dc, target),
                )
                .await??;
                return worker_pump(ws, self.channel, hello, &v.budget, &activity).await;
            }
            Exit::Direct | Exit::Community(_) => {
                runtime
                    .outbound()
                    .connect_public(target, 443, Duration::from_secs(4))
                    .await?
            }
        };
        dc.set_nodelay(true)?;
        dc.write_all(&hello).await?;
        let (r, w) = tokio::io::split(self.channel);
        let (dr, dw) = dc.split();
        tokio::select! {
            res = copy(r, dw, &v.budget, &activity) => res,
            res = copy(dr, w, &v.budget, &activity) => res,
            _ = activity.wait_for_idle(Duration::from_secs(180)) => Ok(())
        }
    }
}
async fn copy(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    budget: &Budget,
    activity: &ClientActivity,
) -> io::Result<()> {
    let mut buf = vec![0; 4096];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        let allowed = budget.spend(n).await?;
        to.write_all(&buf[..allowed]).await?;
        to.flush().await?;
        activity.record();
        if allowed < n {
            return Ok(());
        }
    }
}

// A shared Cloudflare edge serves many origins. Restrict the inner ClientHello
// to the name selected by the signed route, even for an authenticated peer.
async fn read_hello(channel: &mut Channel, name: &str, budget: &Budget) -> io::Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let hello = crate::faketls::read_tls_record_bytes(channel, 16384)
            .await?
            .ok_or_else(|| bad("no TLS hello"))?;
        let mut parser = rustls::server::Acceptor::default();
        parser.read_tls(&mut hello.as_slice())?;
        let accepted = parser
            .accept()
            .map_err(|_| bad("invalid client hello"))?
            .ok_or_else(|| bad("fragmented hello"))?;
        require(
            accepted.client_hello().server_name() == Some(name),
            "unexpected SNI",
        )?;
        require(
            budget.spend(hello.len()).await? == hello.len(),
            "quota exhausted",
        )?;
        Ok(hello)
    })
    .await?
}

impl Volunteer {
    async fn worker(&self, runtime: &Runtime, dc: i16, target: &str) -> io::Result<TgWsStream> {
        let offset = if self.balance {
            self.offset
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % self.workers.len()
        } else {
            0
        };
        for domain in self
            .workers
            .iter()
            .cycle()
            .skip(offset)
            .take(self.workers.len())
        {
            let opts = CfDialOpts {
                cf_ips: runtime.cf_ips(),
                disable_tls: false,
                fail_cooldown: runtime.cf_fail_cooldown(),
            };
            if let Some(ws) = ws_client::connect_cf_worker(
                domain,
                target,
                u32::from(dc.unsigned_abs()),
                dc < 0,
                false,
                Duration::from_secs(2),
                runtime.outbound(),
                opts,
                Some(&runtime.worker_quotas),
            )
            .await
            {
                return Ok(ws);
            }
        }
        Err(bad("no available Worker"))
    }
}

// Worker frames carry arbitrary TCP fragments. Packet alignment belongs to
// the client's inner WebSocket, not to this outer stream.
async fn worker_pump(
    ws: TgWsStream,
    channel: Channel,
    hello: Vec<u8>,
    budget: &Budget,
    activity: &ClientActivity,
) -> io::Result<()> {
    let (mut sink, mut stream) = ws.split();
    let (mut reader, mut writer) = tokio::io::split(channel);
    let send = async {
        sink.send(Message::Binary(hello))
            .await
            .map_err(io::Error::other)?;
        let mut buf = vec![0; 4096];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            let n = budget.spend(n).await?;
            sink.send(Message::Binary(buf[..n].to_vec()))
                .await
                .map_err(io::Error::other)?;
            activity.record();
        }
    };
    let recv = async {
        while let Some(msg) = stream.next().await {
            match msg.map_err(io::Error::other)? {
                Message::Binary(data) => {
                    for part in data.chunks(4096) {
                        let n = budget.spend(part.len()).await?;
                        writer.write_all(&part[..n]).await?;
                        writer.flush().await?;
                        activity.record();
                    }
                }
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => break,
            }
        }
        Ok(())
    };
    tokio::select! {
        res = send => res,
        res = recv => res,
        _ = activity.wait_for_idle(Duration::from_secs(180)) => Ok(()),
    }
}

#[cfg(test)]
mod tests;
