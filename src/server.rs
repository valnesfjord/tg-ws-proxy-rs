//! Process-level proxy server: bind, banner, accept loop.
//!
//! Extracted from the binary so embedders (the Android app, tests) can start
//! and stop the same accept loop the CLI runs, without spawning a process or
//! duplicating the fallback / pool / FD-budget setup.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep_until};
use tracing::{error, info, warn};

use crate::check;
use crate::config::{Config, UpstreamTier};
use crate::default_domains;
use crate::inbound::socks::Socks5;
use crate::inbound::{self, Inbound, Listeners};
use crate::limits::{auto_max_connections, soft_nofile_limit};
use crate::pool::WsPool;
use crate::runtime::{AbortOnDrop, Runtime};

/// Why [`run`] / [`run_with_listen`] stopped before serving, or failed to start.
#[derive(Debug)]
pub enum RunError {
    /// `--outbound-proxy` / `NO_PROXY` could not be parsed.
    InvalidOutbound(String),
    /// A pinned upstream tier (`--pinned-upstream` / `--pinned-media-upstream`)
    /// names a tier nothing configures.
    InvalidPin(String),
    /// `{host}:{port}` is not a valid socket address.
    InvalidListenAddress(String),
    /// Binding a listener or managing its transparent routing failed.
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    /// `--check` ran and at least one probe failed.
    CheckFailed,
}

// Keep the public RunError exhaustive for embedders while distinguishing
// routing failures from socket errors in the startup diagnostic.
#[derive(Debug)]
struct TransparentError(std::io::Error);

impl std::fmt::Display for TransparentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transparent mode failed: {}", self.0)
    }
}

impl std::error::Error for TransparentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOutbound(e) => write!(f, "invalid outbound proxy config: {e}"),
            Self::InvalidPin(e) => write!(f, "invalid pinned upstream config: {e}"),
            Self::InvalidListenAddress(addr) => write!(f, "invalid listen address: {addr}"),
            Self::Bind { source, .. }
                if source.get_ref().is_some_and(|e| e.is::<TransparentError>()) =>
            {
                write!(f, "{source}")
            }
            Self::Bind { addr, source } => write!(f, "cannot bind {addr}: {source}"),
            Self::CheckFailed => write!(f, "connectivity check failed"),
        }
    }
}

impl std::error::Error for RunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Bound address and `tg://` link, handed to [`run_with_listen`] once the
/// listener is up and the startup banner has been logged.
#[derive(Clone, Debug)]
pub struct ListenInfo {
    pub addr: SocketAddr,
    pub tg_link: String,
    /// The optional SOCKS listener, including the actual port when binding port 0.
    pub socks_addr: Option<SocketAddr>,
}

/// Install the rustls `ring` provider if nothing else has yet.
///
/// Safe to call more than once — later calls are ignored, including when a
/// test harness already installed a provider.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Every enabled listener's connection links for `config`, one
/// `inbound<TAB>label<TAB>url` line each: what `--print-links` prints. Nothing
/// is bound, so the links use the configured ports.
pub fn connection_links(config: &Config) -> Result<Vec<String>, RunError> {
    Ok(inbound::planned(config)
        .map_err(RunError::InvalidListenAddress)?
        .iter()
        .flat_map(|plan| plan.links(config))
        .map(|link| format!("{}\t{}\t{}", link.inbound, link.label, link.url))
        .collect())
}

/// Run the proxy until `shutdown` completes.
///
/// Same path as the binary: fetch `--default-domains`, honour `--check`, bind,
/// print the banner, warm the pool, then accept clients.  Completing `shutdown`
/// breaks the accept loop and returns; in-flight connections are dropped with
/// the Tokio runtime that called this.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), RunError> {
    run_with_listen(config, shutdown, |_| {}).await
}

/// Awaits a check's verdict when one is running, and never completes otherwise,
/// so the accept loop can keep a single `select!` shape whether or not
/// `--check-listener` asked for one.
async fn check_verdict(rx: &mut Option<tokio::sync::oneshot::Receiver<bool>>) -> bool {
    match rx {
        Some(rx) => rx.await.unwrap_or(false),
        None => std::future::pending().await,
    }
}

/// [`run`] plus a one-shot callback after the listen socket is bound.
///
/// `on_listen` is how an embedder learns the real port (when `--port 0`) and
/// the `tg://proxy` link without scraping log lines.
pub async fn run_with_listen(
    mut config: Config,
    shutdown: impl Future<Output = ()> + Send,
    on_listen: impl FnOnce(ListenInfo) + Send,
) -> Result<(), RunError> {
    install_crypto_provider();
    if config.interception_port().is_some() {
        inbound::planned(&config).map_err(RunError::InvalidListenAddress)?;
    }

    let outbound = config
        .outbound_connector()
        .map_err(RunError::InvalidOutbound)?;
    let runtime = Runtime::new(outbound)
        .with_cf_ips(config.cf_ips.clone())
        .with_cf_http_fallback(config.cf_http_fallback)
        .with_cf_fail_cooldown(Duration::from_secs(config.cf_fail_cooldown))
        .with_fronting(config.fronting_domain.clone());
    #[cfg(target_os = "linux")]
    let runtime = if config.interception_port().is_some() {
        let mut runtime = runtime;
        runtime.transparent = Some(crate::transparent::Health::new(config.cf_domains.len()));
        config.default_domains |= config.transparent_default_domains();
        runtime
    } else {
        runtime
    };
    let mut runtime = runtime;
    let directory = if config.relay || config.relay_listen.is_some() {
        let invalid = |e: std::io::Error| RunError::InvalidOutbound(format!("relay: {e}"));
        let directory = crate::relay::Directory::load(&config).map_err(invalid)?;
        if config.relay {
            info!(
                "Volunteer routing enabled ({:?}). The coordinator and volunteer see your IP.",
                config.relay_transport
            );
            if config.relay_allow_default_domains {
                warn!(
                    "Community exits enabled. Cloudflare terminates WebSocket TLS for these routes."
                );
            }
            runtime.relay = Some(crate::relay::Client::new(directory.clone(), &config));
        }
        if let Some(addr) = config.relay_listen {
            info!(
                "Volunteering on {addr} with {:?} exits, {} slots, {} Mbit/s combined. Your public IP is shared with clients.",
                config.relay_egress, config.relay_max_connections, config.relay_bandwidth
            );
            runtime.volunteer = Some(
                crate::relay::Volunteer::new(&config, directory.clone(), addr).map_err(invalid)?,
            );
        }
        Some(directory)
    } else {
        None
    };
    let runtime = Arc::new(runtime);
    let _refresh = directory.map(|directory| {
        let runtime = runtime.clone();
        AbortOnDrop(tokio::spawn(async move {
            directory.refresh(runtime.outbound()).await
        }))
    });

    tokio::pin!(shutdown);

    // ── Default CF domain list (--default-domains) ────────────────────────
    // Fetch the obfuscated domain list from GitHub, deobfuscate it, and
    // append the resulting domains to any that were supplied with --cf-domain.
    // Done once here so both --check mode and the normal server path share
    // the same fetched list.  The fetch selects on `shutdown` so an embedder
    // can cancel a slow fetch instead of blocking a stop for the full timeout.
    // A failed fetch serves from the built-in list and, once serving, keeps
    // retrying in the background — see `default_domains::refetch_delays`.
    let mut refetch_onto = None;
    if config.default_domains
        && (config.interception_port().is_some() || config.relay)
        && !config.check
    {
        // The router can boot before WAN or DNS is ready. Start serving with
        // the embedded list and let the existing refresh task replace it.
        refetch_onto = Some(config.cf_domains.clone());
        config
            .cf_domains
            .extend(default_domains::fallback_domains());
    } else if config.default_domains {
        info!("Fetching default CF proxy domain list from GitHub…");
        let fetched = tokio::select! {
            _ = &mut shutdown => {
                info!("proxy stopped");
                return Ok(());
            }
            fetched = default_domains::try_fetch_default_domains(runtime.outbound()) => fetched,
        };
        match fetched {
            Ok(fetched) => {
                info!("  Got {} default CF domain(s)", fetched.len());
                config.cf_domains.extend(fetched);
            }
            Err(e) => {
                let builtin = default_domains::fallback_domains();
                warn!(
                    "Failed to fetch default CF domain list ({}); using the {} built-in \
                     domain(s) until a background re-fetch succeeds",
                    e,
                    builtin.len()
                );
                refetch_onto = Some(config.cf_domains.clone());
                config.cf_domains.extend(builtin);
            }
        }
    }

    // ── Pinned upstream sanity ───────────────────────────────────────────
    // After the domain fetch (so a cfproxy pin plus --default-domains is
    // judged on the fetched list) and before anything binds: a class pinned
    // to an unconfigured tier would drop every connection at runtime.
    config
        .validate_pinned_upstreams()
        .map_err(RunError::InvalidPin)?;
    for (flag, tiers) in [
        ("--pinned-upstream", &config.pinned_upstreams),
        ("--pinned-media-upstream", &config.pinned_media_upstreams),
    ] {
        if let Some(pos) = tiers.iter().position(|t| *t == UpstreamTier::Tcp)
            && pos + 1 != tiers.len()
        {
            warn!(
                "{flag}: tcp is a terminal tier — everything listed after it \
                 ({}) is never reached",
                tiers[pos + 1..]
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }

    // ── Connectivity check mode (--check) ────────────────────────────────
    // Run probes for every configured CF domain and MTProto proxy, print the
    // results, then return.  This lets the user verify their configuration
    // before starting the proxy server.
    //
    // With `--check-listener` there is a socket of our own to probe, so the
    // check runs after the bind below instead, against the listener this
    // process serves on.
    if config.check && !config.check_listener {
        #[cfg(target_os = "linux")]
        if config.interception_port().is_some() {
            return tokio::select! {
                _ = &mut shutdown => Ok(()),
                ok = crate::transparent::check(&config, &runtime) => if ok { Ok(()) } else { Err(RunError::CheckFailed) },
            };
        }
        let all_ok = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            all_ok = check::run_check_with_outbound(&config, runtime.outbound(), None) => all_ok,
        };
        return if all_ok {
            Ok(())
        } else {
            Err(RunError::CheckFailed)
        };
    }

    // ── Bind the server socket ────────────────────────────────────────────
    let bind_host = if config.transparent {
        String::new()
    } else {
        config.bind_host()
    };
    let mut listeners = Vec::new();
    for plan in inbound::planned(&config).map_err(RunError::InvalidListenAddress)? {
        let addr = plan.addr;
        #[cfg(target_os = "linux")]
        let interception = config.interception_port() == Some(addr.port());
        #[cfg(target_os = "linux")]
        if interception
            && addr.is_ipv6()
            && std::fs::read_to_string("/proc/sys/net/ipv6/conf/lo/disable_ipv6")
                .is_ok_and(|value| value.trim() == "1")
        {
            info!("IPv6 is disabled on loopback; intercepting IPv4 Telegram connections");
            continue;
        }
        match plan.bind().await {
            Ok(listener) => listeners.push(listener),
            #[cfg(target_os = "linux")]
            Err(error)
                if interception
                    && addr.is_ipv6()
                    && matches!(
                        error.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
                    ) =>
            {
                info!("IPv6 is unavailable; intercepting IPv4 Telegram connections");
            }
            Err(source) => return Err(RunError::Bind { addr, source }),
        }
    }
    // `planned` puts MTProto first.
    let bound_addr = listeners[0].addr();
    let mtproto_links = listeners[0].links(&config);
    #[cfg(target_os = "linux")]
    let transparent_error = |source: std::io::Error| RunError::Bind {
        addr: bound_addr,
        source: std::io::Error::new(source.kind(), TransparentError(source)),
    };
    #[cfg(target_os = "linux")]
    let transparent = if config.interception_port().is_some() {
        let pick = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
            .map_err(transparent_error)?;
        let ipv6 = listeners.iter().any(|listener| {
            listener.addr().is_ipv6() && Some(listener.addr().port()) == config.interception_port()
        });
        let firewall = crate::transparent::Firewall::install(&config, ipv6)
            .await
            .map_err(transparent_error)?;
        Some((firewall, pick))
    } else {
        None
    };
    let mut socks_addr = None;
    for listener in &listeners[1..] {
        let bound = listener.addr();
        info!("{} Telegram listener: {}", listener.name(), bound);
        for link in listener.links(&config) {
            info!("  {}: {}", link.label, link.url);
        }
        if listener.name() == Socks5::NAME {
            if !bound.ip().is_loopback() {
                warn!(
                    "SOCKS5 has no authentication; restrict this listener to trusted LAN clients"
                );
            }
            socks_addr = Some(bound);
        }
    }
    // planned() appends the volunteer socket last. A saturated public socket
    // must not delay local clients or spend their semaphore permits.
    let volunteer_listener = config.relay_listen.and_then(|_| listeners.pop());
    let mut listeners = Listeners::new(listeners);

    // ── FD budget & effective max_connections ────────────────────────────
    // Each active connection uses 2 FDs: the accepted client socket and the
    // outbound connection to Telegram (WS or TCP fallback).  The pool adds
    // pool_size × dc_buckets × 2 FDs (idle + one in-flight refill per bucket).
    // Auto-compute a safe default when the user has not set --max-connections,
    // so the proxy stays within the process's soft file-descriptor limit.
    let reserved = volunteer_listener
        .as_ref()
        .map_or(0, |_| 2 * usize::from(config.relay_max_connections) + 2);
    let fd_limit = soft_nofile_limit();
    let local_limit = fd_limit.saturating_sub(reserved);
    let dc_redirects = runtime.direct_dc_redirects(&config);
    // Include currently unroutable targets: IPv6 can come up after startup.
    let dc_buckets = config.dc_redirects().len() * 2; // non-media + media per DC
    let max_connections = match config.max_connections {
        Some(n) => {
            let safe = auto_max_connections(local_limit, config.pool_size, dc_buckets);
            if n > safe {
                warn!(
                    "max-connections={} may exceed the safe limit for this system's \
                     FD budget (fd-limit={}, recommended ≤{}). \
                     Consider raising `ulimit -n` or reducing --max-connections.",
                    n, fd_limit, safe
                );
            }
            n
        }
        None => auto_max_connections(local_limit, config.pool_size, dc_buckets),
    };

    // ── Print startup banner ──────────────────────────────────────────────
    let (tg_link, extra_links) = match mtproto_links.split_first() {
        Some((first, rest)) => (first.url.clone(), rest),
        None => (String::new(), &[][..]),
    };

    info!("{}", "=".repeat(60));
    info!(
        "  Telegram MTProto WS Bridge Proxy  (tg-ws-proxy-rs v{})",
        env!("CARGO_PKG_VERSION")
    );
    info!("  Listening on   {}", bound_addr);
    if !config.transparent {
        info!("  Secret:        {}", config.primary_secret());
    }
    if config.interception_port().is_some() {
        info!(
            "  Inbound mode:   transparent TCP on {}",
            config.transparent_interface.join(", ")
        );
    } else if let Some(domain) = config.listen_faketls_domain() {
        info!("  Inbound mode:   FakeTLS ee (SNI: {})", domain);
    } else {
        info!("  Inbound mode:   padded MTProto dd");
    }
    info!("  Target DC IPs:");
    let mut dcs: Vec<_> = dc_redirects.iter().collect();
    dcs.sort_by_key(|(k, _)| *k);
    for (dc, ip) in &dcs {
        info!("    DC{}: {}", dc, ip);
    }

    if config.skip_tls_verify {
        info!("  ⚠  TLS certificate verification DISABLED");
    }

    if !config.cf_domains.is_empty() {
        info!("  Cloudflare proxy domain(s):");
        for d in &config.cf_domains {
            info!("    {} (kws{{N}}.{} subdomains)", d, d);
        }
        if config.cf_balance && config.cf_domains.len() > 1 {
            info!("    ⚖  CF balance mode: connections are round-robin'd across domains");
        }
    }

    let cf_worker_domains = config.cf_worker_domains();
    if !cf_worker_domains.is_empty() {
        info!("  Cloudflare Worker domain(s):");
        for domain in cf_worker_domains {
            info!("    {}", domain);
        }
    }

    if config.cf_http_fallback && !config.cf_domains.is_empty() {
        warn!(
            "  CF HTTP fallback enabled: a timeout can expose the hostname and MTProto connection metadata on port 80"
        );
    }
    if config.cf_disable_tls && (!config.cf_domains.is_empty() || !cf_worker_domains.is_empty()) {
        warn!(
            "  ⚠  CF transport: plaintext ws:// on port 80 — the obfuscated MTProto stream is \
             on the wire in the clear: every frame's auth_key_id is readable and the \
             obfuscation is recoverable from captured bytes (#123), so connections are \
             identifiable. Route media through these tiers, not text."
        );
    }
    if !config.pinned_upstreams.is_empty() || !config.pinned_media_upstreams.is_empty() {
        info!("  Pinned upstream order (default ladder is used for the rest):");
        let names = |tiers: &[UpstreamTier]| {
            tiers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        if !config.pinned_upstreams.is_empty() {
            info!("    non-media: {}", names(&config.pinned_upstreams));
        }
        if !config.pinned_media_upstreams.is_empty() {
            info!("    media: {}", names(&config.pinned_media_upstreams));
        } else if !config.pinned_upstreams.is_empty() {
            info!("    media: inherits non-media pin above");
        }
    }

    if !config.cf_ips.is_empty() {
        info!(
            "  Cloudflare preferred IP(s): {}",
            config
                .cf_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        if config.cf_domains.is_empty() && cf_worker_domains.is_empty() {
            warn!(
                "  ⚠  --cf-ip has no effect: no --cf-domain, --default-domains, \
                 or --cf-worker-domain route is configured"
            );
        }
    }

    if !config.mtproto_proxies.is_empty() {
        info!("  Upstream MTProto proxies (WS fallback):");
        for p in &config.mtproto_proxies {
            info!("    {}:{}", p.host, p.port);
        }
    }

    if let Some(summary) = runtime.outbound().summary() {
        info!("  Outbound proxy: {}", summary);
    }

    if let Some(domain) = runtime.fronting_domain() {
        if dc_redirects.is_empty() {
            warn!(
                "  ⚠  --fronting-domain {} has no effect: no --dc-ip is configured. \
                 Fronting only applies to a direct connection to a DC's real IP \
                 (matching upstream tg-ws-proxy) — it is never used for CF proxy, \
                 CF Worker, or upstream MTProto proxy connections.",
                domain
            );
        } else {
            info!("  Domain fronting: always (SNI {})", domain);
        }
    }

    info!(
        "  Max connections: {} (fd-limit: {})",
        max_connections, fd_limit
    );
    info!("{}", "=".repeat(60));
    if !config.transparent {
        let link_host = config.link_host();
        info!("  Telegram proxy link (use this on all devices):");
        info!("    {}", tg_link);
        if !extra_links.is_empty() {
            info!("  Additional per-user proxy links:");
            for link in extra_links {
                info!("    {}", link.url);
            }
        }

        if link_host != bind_host {
            info!(
                "  ℹ  Link uses auto-detected IP {}. \
             Use --link-ip <IP> to override.",
                link_host
            );
        } else if matches!(bind_host.as_str(), "127.0.0.1" | "::1") {
            warn!(
                "  ⚠  Link shows {} — only the local machine can use this link. \
             Run with --host 0.0.0.0 (or --link-ip <router-LAN-IP>) \
             so other devices on the network can connect.",
                bind_host
            );
        }
        info!("{}", "=".repeat(60));
    }

    on_listen(ListenInfo {
        addr: bound_addr,
        tg_link,
        socks_addr,
    });

    // ── Connection pool warm-up ───────────────────────────────────────────
    let pool = Arc::new(
        WsPool::with_runtime(
            config.pool_size,
            Duration::from_secs(config.pool_max_age),
            Arc::clone(&runtime),
        )
        .with_auto_renew(config.pool_auto_renew),
    );
    // Shared for the rest of the process: every connection reads the same
    // settings, so they are behind one `Arc` instead of a per-connection clone.
    let config = Arc::new(config);
    let _volunteer = volunteer_listener.map(|listener| {
        let v = runtime.volunteer.as_ref().unwrap().clone();
        let runtime = runtime.clone();
        let config = config.clone();
        let pool = pool.clone();
        AbortOnDrop(tokio::spawn(async move {
            let _heartbeat = AbortOnDrop(tokio::spawn(v.clone().run(runtime.clone())));
            let mut active = tokio::task::JoinSet::new();
            let mut public = Listeners::new(vec![listener]);
            loop {
                tokio::select! {
                    _ = active.join_next(), if !active.is_empty() => {}
                    (_, accepted) = public.accept() => {
                        let Ok((stream, peer)) = accepted else {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        };
                        let Some(permit) = v.permit() else { continue };
                        let (config, pool, runtime) = (config.clone(), pool.clone(), runtime.clone());
                        active.spawn(async move {
                            let _permit = permit;
                            inbound::serve(&crate::relay::Listener, stream, peer, config, pool, runtime).await;
                        });
                    }
                }
            }
        }))
    });
    // Connections take their settings from here, so a re-fetched domain list
    // reaches every connection accepted after it lands.
    let (config_tx, config_rx) = watch::channel(Arc::clone(&config));
    #[cfg(target_os = "linux")]
    let transparent = transparent.map(|(firewall, pick)| {
        let monitor = tokio::spawn(crate::transparent::monitor(
            config_rx.clone(),
            Arc::clone(&runtime),
            pick,
            firewall.status_path(),
        ));
        (firewall, AbortOnDrop(monitor))
    });
    let _refetch = match refetch_onto {
        Some(own_domains) if !config.check => Some(AbortOnDrop(tokio::spawn(refetch_domains(
            config_tx,
            own_domains,
            Arc::clone(&runtime),
        )))),
        _ => {
            drop(config_tx);
            None
        }
    };
    {
        let pool_clone = pool.clone();
        let config_clone = Arc::clone(&config);
        tokio::spawn(async move {
            pool_clone.warmup_and_renew(&config_clone).await;
        });
    }

    // ── Own-listener check (--check --check-listener) ─────────────────────
    // The probes run as a task, not before the bind: the listener probe has to
    // be accepted by the loop below, so the two run together, and the loop
    // stops on the verdict.  The socket handed over is the one just bound, so
    // the secret, address and inbound mode are the ones being served rather
    // than copies the user has to repeat.
    let (check_tx, check_rx) = tokio::sync::oneshot::channel::<bool>();
    let mut check_rx = Some(check_rx);
    let _check_keep = if config.check {
        let config = Arc::clone(&config);
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            let all_ok =
                check::run_check_with_outbound(&config, runtime.outbound(), Some(bound_addr)).await;
            let _ = check_tx.send(all_ok);
        });
        None
    } else {
        // Held for the life of the loop, so the receiver never resolves and the
        // selects below keep one shape.
        Some(check_tx)
    };
    let mut check_ok = None;

    // ── Accept loop ───────────────────────────────────────────────────────
    // Acquire a permit before each accept() to cap concurrent connections.
    // This prevents EMFILE (too many open files) by keeping file-descriptor
    // usage bounded: at most `max_connections` client sockets plus the pool
    // connections can be open simultaneously.
    const EMFILE: i32 = 24; // too many open files (per-process fd limit)
    const ENFILE: i32 = 23; // file table overflow (system-wide fd limit)
    let semaphore = Arc::new(Semaphore::new(max_connections));
    let mut warn_fd_error_at = Instant::now();
    #[cfg(target_os = "linux")]
    let mut check_fd_budget_at = Instant::now();
    let mut warn_limit_at = Instant::now();
    loop {
        // Block here when we are already at the connection limit.  Pending
        // TCP connections queue in the kernel backlog until capacity frees up.
        let permit = tokio::select! {
            _ = &mut shutdown => break,
            all_ok = check_verdict(&mut check_rx) => {
                check_ok = Some(all_ok);
                break;
            }
            permit = Arc::clone(&semaphore).acquire_owned() => {
                permit.expect("semaphore closed unexpectedly")
            }
            _ = sleep_until(warn_limit_at), if semaphore.available_permits() == 0 => {
                warn!(max_connections, "Client connection limit reached; waiting for a free slot");
                warn_limit_at = Instant::now() + Duration::from_secs(30);
                continue;
            }
        };

        tokio::select! {
            _ = &mut shutdown => break,
            all_ok = check_verdict(&mut check_rx) => {
                check_ok = Some(all_ok);
                break;
            }
            (listener, accepted) = listeners.accept() => {
                match accepted {
                    // The task holds the permit for the lifetime of the
                    // connection, so the slot frees when it ends.
                    Ok((stream, peer_addr)) => {
                        #[cfg(target_os = "linux")]
                        if Instant::now() >= check_fd_budget_at {
                            crate::limits::warn_fd_pressure(fd_limit);
                            check_fd_budget_at = Instant::now() + Duration::from_secs(30);
                        }
                        listener.spawn(
                        stream,
                        peer_addr,
                        permit,
                        Arc::clone(&config_rx.borrow()),
                        pool.clone(),
                        Arc::clone(&runtime),
                        );
                    }
                    Err(e) => {
                        // EMFILE / ENFILE: the process has run out of file descriptors
                        // (e.g. from pool connections).  Back off longer to let
                        // existing connections close, and log at warn-level to avoid
                        // flooding the log with repeated identical messages.
                        if matches!(e.raw_os_error(), Some(EMFILE) | Some(ENFILE)) {
                            if Instant::now() >= warn_fd_error_at {
                                warn!("accept error: {} — discarding idle pool sockets and backing off", e);
                                warn_fd_error_at = Instant::now() + Duration::from_secs(30);
                            }
                            pool.discard_idle().await;
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        } else {
                            error!("accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Some((firewall, mut monitor)) = transparent {
        monitor.0.abort();
        let _ = (&mut monitor.0).await;
        firewall.remove().await.map_err(transparent_error)?;
    }
    if let Some(all_ok) = check_ok {
        return if all_ok {
            Ok(())
        } else {
            Err(RunError::CheckFailed)
        };
    }

    info!("proxy stopped");
    Ok(())
}

/// Re-fetch the `--default-domains` list after the startup fetch failed, and
/// swap it in for the built-in one once it arrives.
///
/// `own_domains` is the `--cf-domain` list the fetched one is appended to,
/// exactly as at startup.  The pool's spares were opened through the built-in
/// domains and are left alone: they still work, and refill through whichever
/// domain the next connection answers on.
async fn refetch_domains(
    config_tx: watch::Sender<Arc<Config>>,
    own_domains: Vec<String>,
    runtime: Arc<Runtime>,
) {
    let fetched = default_domains::refetch(default_domains::refetch_delays(), || {
        default_domains::try_fetch_default_domains(runtime.outbound())
    })
    .await;
    let Some(fetched) = fetched else {
        warn!(
            "Giving up on re-fetching the default CF domain list; the built-in list stays in use"
        );
        return;
    };

    info!(
        "Re-fetched the default CF domain list: {} domain(s) now in use",
        fetched.len()
    );
    let mut next = Config::clone(&config_tx.borrow());
    next.cf_domains = own_domains;
    next.cf_domains.extend(fetched);
    config_tx.send_replace(Arc::new(next));
}
