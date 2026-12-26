//! Shared per-server runtime state.
//!
//! Holds what every connection needs: the outbound connector, shared HTTP/2
//! media lanes, and the always-on domain-fronting SNI. The WebSocket pool and
//! foreground clients share the same view of the local routes to DC targets.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, UdpSocket};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use crate::config::{Config, default_dc_ip, websocket_dc};
use crate::faketls::ReplayCache;
use crate::outbound::OutboundConnector;

const IPV6_ROUTE_TTL: Duration = Duration::from_secs(60);

/// A task that must end when its owner is cancelled, even when the runtime stays alive.
pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct Runtime {
    pub(crate) h2: crate::cf_h2::Pool,
    outbound: OutboundConnector,
    faketls_replays: OnceLock<Mutex<ReplayCache>>,
    ipv6_routes: Mutex<HashMap<Ipv6Addr, (Instant, bool)>>,
    /// Preferred Cloudflare edges from `--cf-ip`. Empty means DNS picks the
    /// anycast edge as usual.
    cf_ips: Vec<IpAddr>,
    cf_fail_cooldown: Duration,
    pub(crate) cf_http_fallback: bool,
    pub(crate) worker_quotas: crate::ws_client::CooldownMap<String>,
    #[cfg(target_os = "linux")]
    pub(crate) transparent: Option<crate::transparent::Health>,
    /// Domain-fronting SNI, when enabled via `--fronting-domain`. `None` means
    /// fronting is disabled entirely; `Some` means every direct-WebSocket
    /// connect presents it as the SNI — unconditionally, with no trigger
    /// conditions and no cooldown windows (see #111: a reactive switch sends
    /// the real `telegram.org` SNI first, which networks that RST it on sight
    /// never let through).
    fronting_domain: Option<String>,
}

impl Runtime {
    pub fn new(outbound: OutboundConnector) -> Self {
        Self {
            h2: crate::cf_h2::Pool::default(),
            outbound,
            faketls_replays: OnceLock::new(),
            ipv6_routes: Mutex::default(),
            cf_ips: Vec::new(),
            cf_fail_cooldown: Duration::from_secs(60),
            cf_http_fallback: false,
            worker_quotas: crate::ws_client::CooldownMap::new(),
            #[cfg(target_os = "linux")]
            transparent: None,
            fronting_domain: None,
        }
    }

    /// Configure preferred Cloudflare edges (`--cf-ip`).
    pub fn with_cf_ips(mut self, ips: Vec<IpAddr>) -> Self {
        // Explicit Cloudflare edge addresses follow the same family policy as
        // DNS results. IPv6 entries are removed entirely when IPv6 is disabled.
        self.cf_ips = self.outbound.order_ip_addrs(ips);
        self
    }

    pub fn with_cf_http_fallback(mut self, enabled: bool) -> Self {
        self.cf_http_fallback = enabled;
        self
    }

    pub fn with_cf_fail_cooldown(mut self, cooldown: Duration) -> Self {
        self.cf_fail_cooldown = cooldown;
        self
    }

    /// Configure domain fronting. `domain: None` keeps it disabled.
    pub fn with_fronting(mut self, domain: Option<String>) -> Self {
        self.fronting_domain = domain;
        self
    }

    pub fn outbound(&self) -> &OutboundConnector {
        &self.outbound
    }

    // A restarted proxy in an embedder can have a different capacity.
    // Domain list refreshes within the same server must retain replay history.
    pub(crate) fn faketls_replays(&self, capacity: usize) -> &Mutex<ReplayCache> {
        self.faketls_replays
            .get_or_init(|| Mutex::new(ReplayCache::with_capacity(capacity)))
    }

    pub(crate) fn direct_dc_target<'a>(&self, config: &'a Config, dc: u32) -> Option<&'a str> {
        // Repeated `--dc-ip` entries retain their last-first order within each
        // family, while the global IP preference decides which family is
        // considered first. A locally unroutable IPv6 target is skipped and
        // the next candidate (including IPv4) remains eligible.
        let candidates: Vec<(IpAddr, &'a str)> = config
            .dc_ip
            .iter()
            .rev()
            .filter(|(id, _)| *id == dc)
            .filter_map(|(_, ip)| ip.parse::<IpAddr>().ok().map(|addr| (addr, ip.as_str())))
            .collect();
        let ordered = self
            .outbound
            .order_ip_addrs(candidates.iter().map(|(addr, _)| *addr));
        for addr in ordered {
            let Some((_, target)) = candidates.iter().find(|(candidate, _)| *candidate == addr)
            else {
                continue;
            };
            let target = *target;
            if self.can_dial_dc(target) {
                return Some(target);
            }
        }
        None
    }

    pub(crate) fn direct_dc_redirects(&self, config: &Config) -> HashMap<u32, String> {
        let mut redirects = HashMap::new();
        let mut seen = HashSet::new();
        for (dc, _) in &config.dc_ip {
            if seen.insert(*dc)
                && let Some(target) = self.direct_dc_target(config, *dc)
            {
                redirects.insert(*dc, target.to_owned());
            }
        }
        redirects
    }

    fn can_dial_dc(&self, host: &str) -> bool {
        let Ok(ip) = host.parse::<Ipv6Addr>() else {
            return true;
        };
        if !self.outbound.allows_ipv6() {
            return false;
        }
        // A proxy or a marked TCP socket can have a different route to the DC.
        if self.outbound.firewall_mark().is_some() || !self.outbound.connects_directly(host, 443) {
            return true;
        }
        let mut routes = self.ipv6_routes.lock().unwrap();
        if let Some((checked, routed)) = routes.get(&ip)
            && checked.elapsed() < IPV6_ROUTE_TTL
        {
            return *routed;
        }
        // UDP connect asks the kernel to choose a route without sending a packet.
        let routed = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
            .and_then(|socket| socket.connect((ip, 443)))
            .is_ok();
        if !routed && routes.get(&ip).is_none_or(|(_, previous)| *previous) {
            tracing::info!("Skipping direct IPv6 DC target {ip}: no local route");
        }
        routes.insert(ip, (Instant::now(), routed));
        routed
    }

    pub fn cf_ips(&self) -> &[IpAddr] {
        &self.cf_ips
    }

    pub fn cf_fail_cooldown(&self) -> Duration {
        self.cf_fail_cooldown
    }

    pub fn websocket_dc(&self, dc: u32) -> u32 {
        websocket_dc(dc)
    }

    pub fn fallback_ip(&self, dc: u32) -> Option<&'static str> {
        default_dc_ip(dc)
    }

    /// The configured fronting SNI, if fronting is enabled.
    pub fn fronting_domain(&self) -> Option<&str> {
        self.fronting_domain.as_deref()
    }
}

#[cfg(test)]
mod tests;
