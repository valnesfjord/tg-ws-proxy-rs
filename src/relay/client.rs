//! Discovery is per signed DC and coalesced during bursts. Only local observations
//! adjust the order of the few signed assignments. No client reports go upstream.
use super::*;
use super::{directory::Directory, transport::Channel};
use crate::{config::Config, outbound::OutboundConnector, ws_client};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;

pub(crate) type RelayWs = WebSocketStream<tokio_rustls::client::TlsStream<Channel>>;
struct Candidate {
    grant: Grant,
    ticket: Signed,
    verified: [tokio::sync::OnceCell<()>; 2],
}
struct Bundle {
    authority: Key,
    key: Identity,
    nodes: Vec<Candidate>,
    refresh: u64,
    // Keep full Unix timestamps on MIPS, which has no 64-bit atomics.
    retry: Mutex<Option<u64>>,
}
#[derive(Default)]
struct History {
    latency: u64,
    rate: u64,
    backoff: Option<Instant>,
}
type RouteId = (Key, i16, Mode, Exit);
type Stats = Arc<Mutex<HashMap<RouteId, History>>>;
pub(crate) struct Observation {
    stats: Stats,
    id: RouteId,
}
impl Observation {
    pub(crate) fn finished(&self, bytes: u64, elapsed: Duration, failed: bool) {
        let mut stats = self.stats.lock().unwrap();
        let Some(s) = stats.get_mut(&self.id) else {
            return;
        };
        if failed && bytes == 0 {
            s.backoff = Some(Instant::now() + Duration::from_secs(30));
        }
        if self.id.1 < 0 && bytes >= 262144 {
            s.rate = bytes / elapsed.as_secs().max(1);
        }
    }
}
pub(crate) struct Opened {
    pub ws: RelayWs,
    pub observation: Observation,
}
type Bucket = tokio::sync::Mutex<Option<Arc<Bundle>>>;
pub(crate) struct Client {
    directory: Arc<Directory>,
    cache: HashMap<i16, Bucket>,
    stats: Stats,
    transport: Transport,
    community: bool,
}
impl Client {
    pub fn new(directory: Arc<Directory>, config: &Config) -> Self {
        Self {
            directory,
            cache: DCS.into_iter().map(|dc| (dc, Bucket::default())).collect(),
            stats: Stats::default(),
            transport: config.relay_transport,
            community: config.relay_allow_default_domains,
        }
    }
    async fn lookup(&self, out: &OutboundConnector, dc: i16) -> io::Result<Arc<Bundle>> {
        let mut cached = self
            .cache
            .get(&dc)
            .ok_or_else(|| bad("unsupported DC"))?
            .lock()
            .await;
        let t = now();
        let current = self.directory.snapshot()?;
        if let Some(b) = cached.as_ref()
            && b.authority == current.coordinator
            && t < b.refresh
            && b.retry.lock().unwrap().is_none_or(|retry| t < retry)
        {
            return Ok(b.clone());
        }
        let key = Identity::ephemeral()?;
        let req = Lookup {
            community: self.community,
            client: key.public(),
            dc,
            modes: self.transport.modes().to_vec(),
        };
        // Reserve five seconds of the 12-second relay tier for a cold path.
        let result: io::Result<Vec<Signed>> = timeout(
            Duration::from_secs(7),
            self.directory.post(out, "/v1/lookup", &req),
        )
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        let t = now();
        let m = self.directory.snapshot()?;
        require(
            m.coordinator == current.coordinator,
            "coordinator changed during lookup",
        )?;
        let tickets = match result {
            Ok(v) => v,
            Err(e) => {
                if let Some(b) = cached.as_ref()
                    && b.authority == current.coordinator
                    && t < b.refresh
                {
                    *b.retry.lock().unwrap() = Some(t + 30);
                    return Ok(b.clone());
                }
                *cached = Some(Arc::new(Bundle {
                    authority: current.coordinator,
                    retry: Mutex::default(),
                    key,
                    nodes: vec![],
                    refresh: t + 5,
                }));
                return Err(e);
            }
        };
        require(tickets.len() <= 3, "too many relays")?;
        let mut nodes = Vec::new();
        let mut refresh = m.expires.min(t + GRANT_TTL);
        for ticket in tickets {
            let grant: Grant = ticket.verify("grant", &m.coordinator)?;
            grant.validate()?;
            require(
                grant.exit.permitted(self.community)
                    && grant.dc == dc
                    && grant.client == req.client
                    && grant.modes.iter().all(|m| req.modes.contains(m)),
                "misdirected grant",
            )?;
            refresh = refresh.min(grant.expires);
            nodes.push(Candidate {
                grant,
                ticket,
                verified: Default::default(),
            });
        }
        if nodes.is_empty() {
            refresh = t + 5;
        }
        let bundle = Arc::new(Bundle {
            authority: m.coordinator,
            retry: Mutex::default(),
            key,
            nodes,
            refresh,
        });
        *cached = Some(bundle.clone());
        Ok(bundle)
    }
    pub async fn open(&self, out: &OutboundConnector, dc: i16) -> Option<Opened> {
        let bundle = self.lookup(out, dc).await.ok()?;
        let mut choices = Vec::new();
        {
            let stats = self.stats.lock().unwrap();
            for (order, c) in bundle.nodes.iter().enumerate() {
                for &mode in self.transport.modes() {
                    if !c.grant.modes.contains(&mode) {
                        continue;
                    }
                    let id = (c.grant.node.id, dc, mode, c.grant.exit.clone());
                    let h = stats.get(&id);
                    if h.and_then(|h| h.backoff)
                        .is_some_and(|t| t > Instant::now())
                    {
                        continue;
                    }
                    let cost = h.map_or(500, |h| {
                        h.latency + 100_000_000u64.checked_div(h.rate).unwrap_or_default()
                    });
                    choices.push((mode, cost, id, c, order));
                }
            }
        }
        // Interleave transports so a network blocking TLS on every address
        // does not spend the entire ladder deadline on three identical timeouts.
        choices.sort_by_key(|(mode, cost, _, _, order)| (*cost, *order, *mode == Mode::Faketls));
        let mut rejected = Vec::new();
        for (mode, _, id, c, _) in choices {
            if rejected.contains(&id.0) {
                continue;
            }
            let start = Instant::now();
            // A directory probe is not evidence that this client's ISP can
            // reach the same path. Never reuse a probe socket for real data.
            let result = timeout(Duration::from_secs(5), async {
                c.verified[usize::from(mode == Mode::Faketls)]
                    .get_or_try_init(|| async {
                        measure(out, &bundle.key, c, mode).await.map(|_| ())
                    })
                    .await?;
                open_ws(out, &bundle.key, c, mode).await
            })
            .await;
            let mut stats = self.stats.lock().unwrap();
            if stats.len() >= 256 {
                stats.clear();
            }
            let h = stats.entry(id.clone()).or_default();
            if let Ok(Ok(ws)) = result {
                h.latency = start.elapsed().as_millis() as u64;
                h.backoff = None;
                return Some(Opened {
                    ws,
                    observation: Observation {
                        stats: self.stats.clone(),
                        id,
                    },
                });
            }
            let until = Instant::now() + Duration::from_secs(30);
            h.backoff = Some(until);
            if let Ok(Err(e)) = result
                && matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied
                )
            {
                rejected.push(id.0);
                for m in [Mode::Tls, Mode::Faketls] {
                    stats
                        .entry((id.0, dc, m, c.grant.exit.clone()))
                        .or_default()
                        .backoff = Some(until);
                }
            }
        }
        // A node may restart or fill up well before its grant expires.
        // Keep usable tickets when the coordinator itself is unreachable.
        // An existing directory outage backoff takes precedence.
        bundle.retry.lock().unwrap().get_or_insert(now() + 5);
        None
    }
}
async fn channel(
    out: &OutboundConnector,
    key: &Identity,
    c: &Candidate,
    mode: Mode,
) -> io::Result<Channel> {
    let g = &c.grant;
    g.validate()?;
    require(
        g.client == key.public() && g.modes.contains(&mode),
        "unavailable relay mode",
    )?;
    let addr = g.address();
    let tcp = out
        .connect(&addr.ip().to_string(), addr.port(), Duration::from_secs(3))
        .await
        .map_err(io::Error::other)?;
    tcp.set_nodelay(true)?;
    transport::connect(tcp, g, &c.ticket, mode, key).await
}

async fn open_ws(
    out: &OutboundConnector,
    key: &Identity,
    c: &Candidate,
    mode: Mode,
) -> io::Result<RelayWs> {
    let channel = channel(out, key, c, mode).await?;
    let g = &c.grant;
    let domain = g.exit.domain(g.dc);
    let name = ServerName::try_from(domain.clone()).map_err(|_| bad("bad Telegram domain"))?;
    let connector = TlsConnector::from(ws_client::verifying_rustls_config());
    let tls = connector.connect(name, channel).await?;
    let req =
        ws_client::ws_request(&format!("wss://{domain}/apiws"), true).map_err(io::Error::other)?;
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(req, tls, Some(ws_client::ws_config()))
            .await
            .map_err(io::Error::other)?;
    Ok(ws)
}

// Only authenticate the public port. Dropping before the inner ClientHello
// forces the volunteer to close without opening an upstream connection.
pub async fn verify_endpoint(
    out: &OutboundConnector,
    authority: &Identity,
    node: &Node,
    ip: IpAddr,
) -> io::Result<()> {
    require(node.valid() && allowed_ip(ip), "invalid endpoint")?;
    let key = Identity::ephemeral()?;
    let grant = Grant {
        node: node.clone(),
        exit: node.exits[0].clone(),
        ip,
        client: key.public(),
        dc: 2,
        modes: vec![Mode::Tls, Mode::Faketls],
        expires: now() + 30,
    };
    let ticket = authority.sign("grant", &grant)?;
    let c = Candidate {
        grant,
        ticket,
        verified: Default::default(),
    };
    for mode in [Mode::Tls, Mode::Faketls] {
        if let Ok(Ok(_)) = timeout(Duration::from_secs(3), channel(out, &key, &c, mode)).await {
            return Ok(());
        }
    }
    Err(bad("relay port proof failed"))
}

pub async fn probe(
    out: &OutboundConnector,
    authority: &Identity,
    node: Node,
    exit: Exit,
    ip: IpAddr,
    dc: i16,
    mode: Mode,
) -> io::Result<Duration> {
    let key = Identity::ephemeral()?;
    let grant = Grant {
        node,
        exit,
        ip,
        client: key.public(),
        dc,
        modes: vec![mode],
        expires: now() + 60,
    };
    let ticket = authority.sign("grant", &grant)?;
    measure(
        out,
        &key,
        &Candidate {
            grant,
            ticket,
            verified: Default::default(),
        },
        mode,
    )
    .await
}
async fn measure(
    out: &OutboundConnector,
    key: &Identity,
    c: &Candidate,
    mode: Mode,
) -> io::Result<Duration> {
    let start = Instant::now();
    timeout(Duration::from_secs(7), async {
        let ws = open_ws(out, key, c, mode).await?;
        require(
            crate::check::probe_ws(c.grant.dc, ws).await,
            "invalid Telegram resPQ",
        )?;
        Ok(start.elapsed())
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}
pub(crate) async fn check(config: &Config, out: &OutboundConnector) -> bool {
    let result = async {
        let client = Client::new(Directory::load(config)?, config);
        let b = client.lookup(out, 2).await?;
        require(!b.nodes.is_empty(), "no qualified relays for DC2")?;
        let mut passed = true;
        for (i, c) in b.nodes.iter().enumerate() {
            for &mode in config.relay_transport.modes() {
                if !c.grant.modes.contains(&mode) {
                    continue;
                }
                let name = format!("Relay {} DC2 {mode:?} {:?}", i + 1, c.grant.exit);
                match measure(out, &b.key, c, mode).await {
                    Ok(t) => println!("  {name:40}  ... [OK ]  {}ms", t.as_millis()),
                    Err(e) => {
                        println!("  {name:40}  ... [FAIL]  {e}");
                        passed = false;
                    }
                }
            }
        }
        Ok::<_, io::Error>(passed)
    }
    .await;
    result.unwrap_or_else(|e| {
        println!("  Relay DC2 [FAIL]  {e}");
        false
    })
}
