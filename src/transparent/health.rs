//! A TCP handshake or a WebSocket upgrade can succeed while the DC is
//! unreachable. Rank a path only after it answers an MTProto request.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cipher::StreamCipher;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::signal::unix::Signal;
use tokio::sync::watch;
use tracing::{info, warn};

use super::{firewall, relay};
use crate::check::{build_req_pq_multi, matches_res_pq};
use crate::config::{Config, UpstreamTier};
use crate::crypto::{ProtoTag, build_raw_ciphers, generate_relay_init};
use crate::inbound::socks::{DC_IPS, destination_dc, is_telegram};
use crate::runtime::Runtime;
use crate::ws_client::{
    CfDialOpts, TgWsStream, WsConnectResult, cf_record, connect_cf_proxy_record,
    connect_ws_for_dc_with_outbound, ws_recv, ws_send,
};

const OBSERVED_LIMIT: usize = 64;
const PROBE_CONCURRENCY: usize = 4;
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
const FAILED_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const DCS: [i16; 12] = [1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 203, -203];

#[derive(Default)]
struct Measurements {
    observed: VecDeque<(SocketAddr, i16)>,
    snapshot: Option<Snapshot>,
}

struct Snapshot {
    config: Weak<Config>,
    checked: Instant,
    confirmed: HashSet<SocketAddr>,
    domains: BTreeMap<i16, Arc<[String]>>,
    status: Value,
}

pub(crate) struct Health {
    manual_domains: usize,
    measurements: Mutex<Measurements>,
}

impl Health {
    pub(crate) fn new(manual_domains: usize) -> Self {
        Self {
            manual_domains,
            measurements: Mutex::default(),
        }
    }

    /// Remember exact client destinations, including nonstandard ports.
    pub(crate) fn observe(&self, destination: SocketAddr, dc: i16) -> bool {
        let mut state = self.measurements.lock().unwrap();
        if !state.observed.iter().any(|&(addr, _)| addr == destination) {
            if state.observed.len() == OBSERVED_LIMIT {
                state.observed.pop_front();
            }
            state.observed.push_back((destination, dc));
        }
        state.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.checked.elapsed() <= REFRESH_INTERVAL * 2
                && snapshot.confirmed.contains(&destination)
        })
    }

    pub(crate) fn tcp_failed(&self, destination: SocketAddr) {
        if let Some(snapshot) = &mut self.measurements.lock().unwrap().snapshot {
            snapshot.confirmed.remove(&destination);
        }
    }

    pub(crate) fn domains(&self, dc: i16, config: &Config) -> Option<Arc<[String]>> {
        let state = self.measurements.lock().unwrap();
        let snapshot = state.snapshot.as_ref()?;
        if !std::ptr::eq(snapshot.config.as_ptr(), config) {
            return None;
        }
        snapshot.domains.get(&dc).cloned()
    }

    fn observed(&self) -> Vec<(SocketAddr, i16)> {
        self.measurements
            .lock()
            .unwrap()
            .observed
            .iter()
            .copied()
            .collect()
    }
}

#[derive(Clone, Copy)]
enum Probe {
    Tcp(SocketAddr),
    Cf(usize),
    Ws,
}

#[derive(Default)]
struct DcResult {
    tcp_tested: usize,
    tcp_ok: usize,
    cf: Vec<(usize, Duration)>,
    ws: bool,
}

struct Survey {
    results: BTreeMap<i16, DcResult>,
    confirmed: HashSet<SocketAddr>,
    checked: Instant,
}

impl Survey {
    fn has_reply(&self) -> bool {
        self.results
            .values()
            .any(|result| result.tcp_ok > 0 || !result.cf.is_empty() || result.ws)
    }

    fn status(&self, config: &Config) -> Value {
        let routes: Vec<_> = DCS
            .into_iter()
            .filter_map(|dc| {
                let result = self.results.get(&dc)?;
                let best = result.cf.first().map(|(index, elapsed)| {
                    json!({"domain": config.cf_domains[*index], "ms": elapsed.as_millis()})
                });
                Some(json!({
                    "dc": dc.unsigned_abs(),
                    "media": dc < 0,
                    "tcp_tested": result.tcp_tested,
                    "tcp_ok": result.tcp_ok,
                    "cloudflare": best,
                }))
            })
            .collect();
        json!({
            "pid": std::process::id(),
            "checked_at": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            "routes": routes,
        })
    }

    fn ordered_domains(&self, config: &Config, manual: usize) -> BTreeMap<i16, Arc<[String]>> {
        if config.cf_balance || manual >= config.cf_domains.len() {
            return BTreeMap::new();
        }
        self.results
            .iter()
            .filter_map(|(&dc, result)| {
                let ranked: Vec<_> = result
                    .cf
                    .iter()
                    .map(|&(index, _)| index)
                    .filter(|&index| index >= manual)
                    .collect();
                if ranked.is_empty() {
                    return None;
                }
                let domains = config.cf_domains[..manual]
                    .iter()
                    .chain(ranked.iter().map(|&index| &config.cf_domains[index]))
                    .chain(
                        (manual..config.cf_domains.len())
                            .filter(|index| !ranked.contains(index))
                            .map(|index| &config.cf_domains[index]),
                    )
                    .cloned()
                    .collect();
                Some((dc, domains))
            })
            .collect()
    }
}

fn tier_enabled(config: &Config, dc: i16, tier: UpstreamTier) -> bool {
    let Some(tiers) = config.forced_upstreams(dc < 0) else {
        return true;
    };
    for candidate in tiers {
        if *candidate == tier {
            return true;
        }
        if *candidate == UpstreamTier::Tcp {
            break;
        }
    }
    false
}

async fn measure(
    config: &Config,
    runtime: &Runtime,
    observed: Vec<(SocketAddr, i16)>,
    check: bool,
) -> Survey {
    let mut targets: BTreeMap<_, _> = observed.into_iter().collect();
    for ip in DC_IPS
        .iter()
        .map(|&(_, ip)| ip)
        .chain(config.socks_dc.iter().map(|entry| entry.ip))
    {
        if is_telegram(ip)
            && let Some(dc) = destination_dc(ip, config)
        {
            targets.insert(SocketAddr::new(ip, 443), dc);
        }
    }
    let tcp = targets
        .into_iter()
        .filter(|&(_, dc)| tier_enabled(config, dc, UpstreamTier::Tcp))
        .map(|(addr, dc)| (dc, Probe::Tcp(addr)));
    let domain_count = config.cf_domains.len();
    let cf = DCS
        .into_iter()
        .filter(|&dc| tier_enabled(config, dc, UpstreamTier::Cfproxy))
        .flat_map(move |dc| (0..domain_count).map(move |index| (dc, Probe::Cf(index))));
    let ws = DCS.into_iter().filter_map(|dc| {
        (check && tier_enabled(config, dc, UpstreamTier::Ws)).then_some((dc, Probe::Ws))
    });
    let jobs = stream::iter(tcp.chain(ws).chain(cf))
        .map(|(dc, probe)| async move { (dc, probe, run_probe(dc, probe, config, runtime).await) })
        .buffer_unordered(PROBE_CONCURRENCY);
    tokio::pin!(jobs);
    let mut survey = Survey {
        results: BTreeMap::new(),
        confirmed: HashSet::new(),
        checked: Instant::now(),
    };
    while let Some((dc, probe, elapsed)) = jobs.next().await {
        let result = survey.results.entry(dc).or_default();
        match probe {
            Probe::Tcp(addr) => {
                result.tcp_tested += 1;
                if elapsed.is_some() {
                    result.tcp_ok += 1;
                    survey.confirmed.insert(addr);
                }
            }
            Probe::Cf(index) => {
                if let Some(elapsed) = elapsed {
                    result.cf.push((index, elapsed));
                }
            }
            Probe::Ws => result.ws = elapsed.is_some(),
        }
    }
    for result in survey.results.values_mut() {
        result.cf.sort_by_key(|&(index, elapsed)| (elapsed, index));
    }
    survey
}

async fn run_probe(dc: i16, probe: Probe, config: &Config, runtime: &Runtime) -> Option<Duration> {
    let start = Instant::now();
    let succeeded = tokio::time::timeout(PROBE_TIMEOUT, async {
        match probe {
            Probe::Tcp(addr) => probe_tcp(dc, addr, runtime).await.unwrap_or(false),
            Probe::Cf(index) => {
                let WsConnectResult::Connected(ws) = connect_cf_proxy_record(
                    &cf_record(u32::from(dc.unsigned_abs()), &config.cf_domains[index]),
                    config.skip_tls_verify,
                    PROBE_TIMEOUT,
                    runtime.outbound(),
                    CfDialOpts {
                        cf_ips: runtime.cf_ips(),
                        disable_tls: config.cf_disable_tls,
                        fail_cooldown: runtime.cf_fail_cooldown(),
                    },
                    config.cf_http_fallback,
                )
                .await
                else {
                    return false;
                };
                probe_ws(dc, ws).await
            }
            Probe::Ws => {
                let dc_id = u32::from(dc.unsigned_abs());
                let Some(ip) = runtime.direct_dc_target(config, dc_id) else {
                    return false;
                };
                let result = connect_ws_for_dc_with_outbound(
                    ip,
                    runtime.websocket_dc(dc_id),
                    dc < 0,
                    config.skip_tls_verify,
                    PROBE_TIMEOUT,
                    runtime.outbound(),
                    runtime.fronting_domain(),
                )
                .await;
                match result.ws {
                    Some(ws) => probe_ws(dc, ws).await,
                    None => false,
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    succeeded.then(|| start.elapsed())
}

async fn probe_tcp(dc: i16, addr: SocketAddr, runtime: &Runtime) -> std::io::Result<bool> {
    let Ok(mut remote) = relay::connect(addr, runtime, PROBE_TIMEOUT).await else {
        return Ok(false);
    };
    let init = generate_relay_init(ProtoTag::PaddedIntermediate, dc);
    let (mut enc, mut dec) = build_raw_ciphers(&init);
    let request = build_req_pq_multi();
    let mut wire = request;
    enc.apply_keystream(&mut wire);
    remote.write_all(&init).await?;
    remote.write_all(&wire).await?;

    let mut len = [0; 4];
    remote.read_exact(&mut len).await?;
    dec.apply_keystream(&mut len);
    let n = u32::from_le_bytes(len) as usize;
    if !(40..=1024).contains(&n) {
        return Ok(false);
    }
    let mut reply = vec![0; n + 4];
    reply[..4].copy_from_slice(&len);
    remote.read_exact(&mut reply[4..]).await?;
    dec.apply_keystream(&mut reply[4..]);
    Ok(matches_res_pq(&request, &reply))
}

async fn probe_ws(dc: i16, mut ws: TgWsStream) -> bool {
    let init = generate_relay_init(ProtoTag::PaddedIntermediate, dc);
    let (mut enc, mut dec) = build_raw_ciphers(&init);
    let request = build_req_pq_multi();
    let mut wire = request;
    enc.apply_keystream(&mut wire);
    if ws_send(&mut ws, init.to_vec()).await.is_err()
        || ws_send(&mut ws, wire.to_vec()).await.is_err()
    {
        return false;
    }
    let Some(mut reply) = ws_recv(&mut ws).await else {
        return false;
    };
    dec.apply_keystream(&mut reply);
    matches_res_pq(&request, &reply)
}

pub(crate) async fn check(config: &Config, runtime: &Runtime) -> bool {
    let survey = measure(config, runtime, Vec::new(), true).await;
    for dc in DCS {
        if let Some(result) = survey.results.get(&dc) {
            let domain = result.cf.first().map(|(index, duration)| {
                format!("{} ({}ms)", config.cf_domains[*index], duration.as_millis())
            });
            println!(
                "  DC{}{}  TCP {}/{}  direct WS {}  CF {}",
                dc.unsigned_abs(),
                if dc < 0 { " media" } else { "" },
                result.tcp_ok,
                result.tcp_tested,
                if result.ws { "OK" } else { "—" },
                domain.as_deref().unwrap_or("—"),
            );
        }
    }
    if !config.cf_worker_domains().is_empty() || !config.mtproto_proxies.is_empty() {
        crate::check::run_check_with_outbound(config, runtime.outbound(), None).await
    } else {
        survey.has_reply()
    }
}

pub(crate) async fn monitor(
    mut config_rx: watch::Receiver<Arc<Config>>,
    runtime: Arc<Runtime>,
    mut pick: Signal,
    status_path: PathBuf,
) {
    let health = runtime.transparent.as_ref().unwrap();
    loop {
        let config = Arc::clone(&config_rx.borrow_and_update());
        let survey = measure(&config, &runtime, health.observed(), false).await;
        let success = survey.has_reply();
        {
            let mut state = health.measurements.lock().unwrap();
            if success || state.snapshot.is_none() {
                let status = survey.status(&config);
                let domains = survey.ordered_domains(&config, health.manual_domains);
                state.snapshot = Some(Snapshot {
                    config: Arc::downgrade(&config),
                    checked: survey.checked,
                    confirmed: survey.confirmed,
                    domains,
                    status,
                });
            }
        }
        let status = health
            .measurements
            .lock()
            .unwrap()
            .snapshot
            .as_ref()
            .unwrap()
            .status
            .clone();
        if let Err(error) = firewall::write_status(&status_path, &status) {
            warn!(%error, "could not publish transparent route status");
        }
        info!(success, "transparent route measurements finished");
        let delay =
            if success || config.cf_domains.is_empty() && !config.pinned_upstreams.is_empty() {
                REFRESH_INTERVAL
            } else {
                FAILED_REFRESH_INTERVAL
            };
        tokio::select! {
            _ = pick.recv() => {}
            _ = tokio::time::sleep(delay) => {}
            result = config_rx.changed() => if result.is_err() { return },
        }
    }
}
