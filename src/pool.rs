//! Pre-warmed WebSocket connection pool.
//!
//! Maintaining a small pool of idle WebSocket connections to each Telegram DC
//! eliminates the TLS + WebSocket handshake latency on the critical path of a
//! new client connection (typical saving: 100–400 ms).
//!
//! The pool is keyed by `(dc_id, is_media)`.  Background refill tasks run
//! after each pool hit to keep the bucket at `pool_size` connections.
//!
//! The Cloudflare tiers are pooled in the same struct but held to a much
//! tighter budget — see [`CF_POOL_MAX`].  They matter more than the direct pool
//! does: a client that reaches Telegram through Cloudflare pays *two*
//! handshakes (to the Cloudflare edge, then Cloudflare's own connection onward)
//! before its first byte moves, and Telegram opens a fresh connection per media
//! transfer, so on a blocked network that cost lands on every download.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Mutex as StdMutex;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tracing::{debug, warn};

use futures_util::{FutureExt, StreamExt, stream};

use crate::config::{Config, UpstreamTier};
use crate::outbound::OutboundConnector;
use crate::runtime::Runtime;
use crate::ws_client::{
    CfDialOpts, TgWsStream, connect_cf_proxy_record, connect_cf_worker,
    connect_ws_for_dc_with_outbound, media_tag,
};

/// Idle Cloudflare connections kept per `(tier, dc, is_media)`.
///
/// One, regardless of `--pool-size`.  Each one holds a connection open on
/// someone else's account — a Worker request against its free-plan daily quota,
/// or a socket on whichever `--cf-domain` served it, which with
/// `--default-domains` is a community-run zone.  The pool is there to cover the
/// *next* connection, not a burst.  Upstream settled on the same number for its
/// Worker pool in v1.9.1.
const CF_POOL_MAX: usize = 1;

/// Keep startup and refill latency bounded without making a large
/// `--pool-size` fan out into an equally large TCP/TLS handshake burst.
const POOL_CONNECT_CONCURRENCY: usize = 2;
const WARMUP_BUCKET_CONCURRENCY: usize = 2;
/// How long after its connections expire a warm bucket is renewed.
const RENEW_AFTER_EXPIRY: Duration = Duration::from_secs(1);

/// Which Cloudflare tier a pooled connection belongs to.  Pooled separately
/// because the two are not interchangeable at the far end: a Worker is a raw
/// TCP tunnel, a `--cf-domain` fronts Telegram's own WebSocket endpoint.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CfTier {
    Worker,
    Proxy,
}

impl CfTier {
    fn label(self) -> &'static str {
        match self {
            Self::Worker => "CF Worker",
            Self::Proxy => "CF proxy",
        }
    }
}

struct PoolEntry {
    ws: TgWsStream,
    created: Instant,
}

/// A pooled Cloudflare connection, tagged with the domain it was opened
/// through so a pool hit logs like a fresh connect.
struct CfEntry {
    ws: TgWsStream,
    created: Instant,
    domain: String,
    /// The transparent route's full preference order when the spare was made.
    proxy_order: Option<Arc<[String]>>,
    /// Kept alongside the connection so taking it from the pool is enough to
    /// describe its replacement.
    dst: String,
    skip_tls_verify: bool,
    connect_timeout: Duration,
    /// `--cf-disable-tls`, kept for the replacement dial.
    disable_tls: bool,
}

/// Everything a background Cloudflare refill needs to reopen one connection.
pub struct CfTarget {
    pub tier: CfTier,
    pub dc: u32,
    pub is_media: bool,
    /// Telegram DC IP the Worker opens its TCP tunnel to.  Unused by
    /// [`CfTier::Proxy`], which reaches the DC through Cloudflare's own routing.
    pub dst: String,
    /// The hostname the spare is dialled at, exactly: the Worker's own name,
    /// or the proxy tier's expanded `kws{N}` record.
    pub domain: String,
    pub skip_tls_verify: bool,
    pub connect_timeout: Duration,
    /// `--cf-disable-tls`: reopen the spare over plaintext `ws://` :80.
    pub disable_tls: bool,
}

impl CfTarget {
    fn key(&self) -> CfKey {
        (self.tier, self.dc, self.is_media)
    }
}

type CfKey = (CfTier, u32, bool);
type PoolKey = (u32, bool);

#[derive(Default)]
struct Bucket {
    entries: Vec<PoolEntry>,
    // A hit during a dial can see a different IPv6 route to the same DC.
    // Keep only the latest request, including a veto during cooldown.
    refill: Option<DirectTarget>,
}

#[derive(Clone)]
struct DirectTarget {
    ip: String,
    skip_tls: bool,
}

type Reservations<K> = Arc<StdMutex<HashSet<K>>>;

pub struct WsPool {
    pool_size: usize,
    /// Maximum age for a pooled connection.  Connections older than this are
    /// discarded on next use rather than handed to a client.
    max_age: Duration,
    runtime: Arc<Runtime>,
    idle: Mutex<HashMap<PoolKey, Bucket>>,
    cf_idle: Mutex<HashMap<CfKey, Vec<CfEntry>>>,
    cf_refilling: Reservations<CfKey>,
    /// Tracks which (dc, is_media) buckets currently have a refill in flight.
    /// Prevents a stampede of concurrent refill tasks when many clients arrive
    /// simultaneously by reserving a bucket before spawning its refill task.
    ///
    /// Uses a standard (non-async) mutex because the critical section is tiny
    /// (a single HashSet insert/remove) and never holds the lock across an
    /// await point, which enables a simple Drop-based cleanup guard.
    refilling: Reservations<PoolKey>,
    auto_renew: bool,
    renewing: Reservations<PoolKey>,
    #[cfg(test)]
    refill_task_spawns: AtomicUsize,
    #[cfg(test)]
    cf_refill_task_spawns: AtomicUsize,
    #[cfg(test)]
    renewal_spawns: AtomicUsize,
}

/// Reserve before spawning so shutdown also releases never-polled tasks.
struct RefillGuard<K: Eq + Hash> {
    set: Reservations<K>,
    key: K,
}

impl<K: Eq + Hash + Copy> RefillGuard<K> {
    fn reserve(set: &Reservations<K>, key: K) -> Option<Self> {
        set.lock().unwrap().insert(key).then(|| Self {
            set: Arc::clone(set),
            key,
        })
    }
}

impl<K: Eq + Hash> Drop for RefillGuard<K> {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.key);
    }
}

impl WsPool {
    pub fn new(pool_size: usize, max_age: Duration) -> Self {
        Self::with_runtime(
            pool_size,
            max_age,
            Arc::new(Runtime::new(OutboundConnector::direct())),
        )
    }

    pub fn with_runtime(pool_size: usize, max_age: Duration, runtime: Arc<Runtime>) -> Self {
        Self {
            pool_size,
            max_age,
            runtime,
            idle: Mutex::new(HashMap::new()),
            cf_idle: Mutex::new(HashMap::new()),
            cf_refilling: Reservations::default(),
            refilling: Reservations::default(),
            auto_renew: false,
            renewing: Reservations::default(),
            #[cfg(test)]
            refill_task_spawns: AtomicUsize::new(0),
            #[cfg(test)]
            cf_refill_task_spawns: AtomicUsize::new(0),
            #[cfg(test)]
            renewal_spawns: AtomicUsize::new(0),
        }
    }

    /// Renew warm buckets on a timer (`--pool-auto-renew`); off by default.
    pub(crate) fn with_auto_renew(mut self, enabled: bool) -> Self {
        self.auto_renew = enabled;
        self
    }

    pub(crate) fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// Return spare descriptors to the OS after an accept fails with EMFILE.
    /// Active bridges own their sockets separately from these idle buckets.
    pub(crate) async fn discard_idle(&self) {
        self.idle.lock().await.clear();
        self.cf_idle.lock().await.clear();
    }

    /// Take a pre-warmed connection from the pool, if available and fresh.
    ///
    /// Returns `Some(ws)` on a pool hit, `None` if the bucket is empty or
    /// all entries were stale.  Schedules a background refill either way.
    /// `allow_refill` is the caller's verdict on whether `target_ip` is worth
    /// dialling in the background at all.  A pre-connect into an address that
    /// is currently timing out costs a connect timeout per pooled slot and can
    /// never succeed, so the routing layer — which owns that knowledge — gets
    /// to veto it.
    pub async fn get(
        self: &Arc<Self>,
        dc: u32,
        is_media: bool,
        target_ip: &str,
        skip_tls_verify: bool,
        allow_refill: bool,
    ) -> Option<TgWsStream> {
        if self.pool_size == 0 {
            return None;
        }
        let now = Instant::now();
        let mut lock = self.idle.lock().await;
        let bucket = lock.entry((dc, is_media)).or_default();
        if !allow_refill {
            bucket.refill = None;
        } else if bucket
            .refill
            .as_ref()
            .is_none_or(|target| target.ip != target_ip || target.skip_tls != skip_tls_verify)
        {
            bucket.refill = Some(DirectTarget {
                ip: target_ip.to_owned(),
                skip_tls: skip_tls_verify,
            });
        }

        // Drain from the back (LIFO) so the freshest connections are used first.
        while let Some(mut entry) = bucket.entries.pop() {
            if now.saturating_duration_since(entry.created) > self.max_age {
                // Entry is stale; drop it (close happens on drop via tungstenite).
                continue;
            }

            // Non-blocking liveness check: if the server has already closed the
            // WebSocket (TCP FIN received), `next()` resolves immediately with
            // `None` or an error.  Any message arriving on an idle pre-warmed
            // connection (close, error, or unexpected data) is treated as a sign
            // that the connection is in an invalid state and should be discarded.
            if entry.ws.next().now_or_never().is_some() {
                debug!(
                    "pool: discarding stale DC{}{} connection",
                    dc,
                    media_tag(is_media)
                );
                continue;
            }

            let remaining = bucket.entries.len();
            drop(lock);

            debug!(
                "pool hit DC{}{} ({} left)",
                dc,
                media_tag(is_media),
                remaining
            );

            // Schedule a background task to refill the bucket.
            if allow_refill {
                self.schedule_refill((dc, is_media));
            }

            return Some(entry.ws);
        }

        // Bucket is empty (or fully stale).
        drop(lock);

        if allow_refill {
            self.schedule_refill((dc, is_media));
        }

        None
    }

    /// Take a pre-opened Cloudflare connection, if one is idle and fresh.
    ///
    /// Returns the connection and the domain it runs through.  Cheap on a
    /// miss — the routing path reaches this before it knows which domain it
    /// will end up using, so nothing is built until there is something to
    /// re-open.
    pub async fn cf_get(
        self: &Arc<Self>,
        tier: CfTier,
        dc: u32,
        is_media: bool,
    ) -> Option<(TgWsStream, String)> {
        self.cf_get_for_order(tier, dc, is_media, None).await
    }

    pub(crate) async fn cf_get_for_order(
        self: &Arc<Self>,
        tier: CfTier,
        dc: u32,
        is_media: bool,
        proxy_order: Option<&[String]>,
    ) -> Option<(TgWsStream, String)> {
        let now = Instant::now();
        let mut lock = self.cf_idle.lock().await;
        let bucket = lock.get_mut(&(tier, dc, is_media))?;

        while let Some(mut entry) = bucket.pop() {
            if proxy_order.is_some_and(|order| entry.proxy_order.as_deref() != Some(order)) {
                continue;
            }
            if now.saturating_duration_since(entry.created) > self.max_age
                || entry.ws.next().now_or_never().is_some()
            {
                debug!(
                    "{} pool: discarding stale DC{}{} connection",
                    tier.label(),
                    dc,
                    media_tag(is_media)
                );
                continue;
            }

            drop(lock);
            self.cf_prefetch_for_order(
                CfTarget {
                    tier,
                    dc,
                    is_media,
                    dst: entry.dst,
                    domain: entry.domain.clone(),
                    skip_tls_verify: entry.skip_tls_verify,
                    connect_timeout: entry.connect_timeout,
                    disable_tls: entry.disable_tls,
                },
                entry.proxy_order,
            );

            return Some((entry.ws, entry.domain));
        }

        None
    }

    /// Start opening one spare Cloudflare connection in the background.
    ///
    /// Deliberately only called off a connection that just worked, so a dead
    /// Worker (or a network that cannot reach Cloudflare at all) is not
    /// dialled again behind the user's back on every client connection.
    pub fn cf_prefetch(self: &Arc<Self>, target: CfTarget) {
        self.cf_prefetch_for_order(target, None);
    }

    pub(crate) fn cf_prefetch_for_order(
        self: &Arc<Self>,
        target: CfTarget,
        proxy_order: Option<Arc<[String]>>,
    ) {
        if self.pool_size == 0 {
            return;
        }

        let Some(guard) = RefillGuard::reserve(&self.cf_refilling, target.key()) else {
            return;
        };

        let pool = Arc::clone(self);
        #[cfg(test)]
        self.cf_refill_task_spawns.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            pool.cf_refill_reserved(guard, target, proxy_order).await;
        });
    }

    pub(crate) async fn warmup_and_renew(self: &Arc<Self>, config: &Config) {
        self.warmup(config).await;
        if self.auto_renew {
            for (&key, bucket) in self.idle.lock().await.iter() {
                self.renew_from_bucket(key, bucket);
            }
        }
    }

    /// Warm up the pool for all configured DCs without scheduling timers.
    pub async fn warmup(&self, config: &Config) {
        let dc_redirects = self.runtime.direct_dc_redirects(config);
        let skip_tls = config.skip_tls_verify;
        let pool_size = self.pool_size;

        // A class pinned away from the ws tier never draws from its pool
        // bucket, so pre-warming it only dials into a path no client will
        // use.
        let pinned_off_ws = |is_media: bool| {
            config
                .forced_upstreams(is_media)
                .is_some_and(|tiers| !tiers.contains(&UpstreamTier::Ws))
        };
        let (skip_non_media, skip_media) = (pinned_off_ws(false), pinned_off_ws(true));

        let jobs = dc_redirects.into_iter().flat_map(|(dc, ip)| {
            [false, true].into_iter().filter_map(move |is_media| {
                let skip = if is_media { skip_media } else { skip_non_media };
                (!skip).then(|| (dc, ip.clone(), is_media))
            })
        });
        let mut batches = stream::iter(jobs)
            .map(|(dc, ip, is_media)| async move {
                let connections = self
                    .connect_batch(&ip, dc, is_media, skip_tls, pool_size)
                    .await;
                (dc, ip, is_media, connections)
            })
            .buffer_unordered(WARMUP_BUCKET_CONCURRENCY);

        while let Some((dc, ip, is_media, new_conns)) = batches.next().await {
            if new_conns.is_empty() {
                continue;
            }
            let mut lock = self.idle.lock().await;
            // Never overwrite a route or veto from a hit during warmup.
            let bucket = &mut lock
                .entry((dc, is_media))
                .or_insert_with(|| Bucket {
                    refill: self.auto_renew.then_some(DirectTarget { ip, skip_tls }),
                    ..Bucket::default()
                })
                .entries;

            // A foreground request can finish refilling this bucket while
            // the startup dials are pending.
            let room = pool_size.saturating_sub(bucket.len());
            for ws in new_conns.into_iter().take(room) {
                bucket.push(PoolEntry {
                    ws,
                    created: Instant::now(),
                });
            }
        }

        debug!("WS pool warmup complete");
    }

    // ── Internal ─────────────────────────────────────────────────────────

    fn schedule_refill(self: &Arc<Self>, key: PoolKey) {
        let Some(guard) = RefillGuard::reserve(&self.refilling, key) else {
            return;
        };

        let pool = Arc::clone(self);
        #[cfg(test)]
        self.refill_task_spawns.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            pool.refill_reserved(guard).await;
        });
    }

    fn renew_from_bucket(self: &Arc<Self>, key: PoolKey, bucket: &Bucket) {
        if self.auto_renew
            && bucket.refill.is_some()
            && let Some(oldest) = bucket.entries.first()
            && let Some(at) = oldest
                .created
                .checked_add(self.max_age)
                .and_then(|expiry| expiry.checked_add(RENEW_AFTER_EXPIRY))
        {
            self.schedule_renewal_at(key, at);
        }
    }

    // One timer per bucket. A replacement is always newer, so an old timer
    // can wake early, in which case even a full bucket needs a new timer.
    // Keep neither the pool nor a possibly obsolete route alive while asleep.
    fn schedule_renewal_at(self: &Arc<Self>, key: PoolKey, at: Instant) {
        if !self.auto_renew || self.pool_size == 0 {
            return;
        }
        let Some(guard) = RefillGuard::reserve(&self.renewing, key) else {
            return;
        };
        let pool: Weak<Self> = Arc::downgrade(self);
        #[cfg(test)]
        self.renewal_spawns.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await;
            drop(guard);
            if let Some(pool) = pool.upgrade() {
                pool.schedule_refill(key);
            }
        });
    }

    async fn refill_reserved(self: &Arc<Self>, guard: RefillGuard<PoolKey>) {
        let key = guard.key;
        let (dc, is_media) = key;
        let mut idle = self.idle.lock().await;
        // Snapshot expiry once. With a short max_age, chasing connections
        // that expire during the dial could make one renewal loop forever.
        if self.auto_renew
            && let Some(bucket) = idle.get_mut(&key)
        {
            let now = Instant::now();
            bucket
                .entries
                .retain(|entry| now.saturating_duration_since(entry.created) <= self.max_age);
        }
        while let Some(bucket) = idle.get_mut(&key) {
            let needed = self.pool_size.saturating_sub(bucket.entries.len());
            if needed == 0 {
                break;
            }
            let target = if self.auto_renew {
                bucket.refill.clone()
            } else {
                bucket.refill.take()
            };
            let Some(target) = target else {
                break;
            };
            // Another DC sharing this address may have timed out since get().
            if !crate::proxy::direct_refill_allowed(&target.ip) {
                break;
            }
            drop(idle);

            let new_conns = self
                .connect_batch(&target.ip, dc, is_media, target.skip_tls, needed)
                .await;
            let failed = new_conns.len() < needed;
            idle = self.idle.lock().await;
            // EMFILE recovery may have discarded the bucket during the dial.
            let Some(bucket) = idle.get_mut(&key) else {
                break;
            };
            let room = self.pool_size.saturating_sub(bucket.entries.len());
            for ws in new_conns.into_iter().take(room) {
                bucket.entries.push(PoolEntry {
                    ws,
                    created: Instant::now(),
                });
            }
            debug!(
                "pool refilled DC{}{}: {} ready",
                dc,
                media_tag(is_media),
                bucket.entries.len()
            );
            // Never retry a failed batch in the background.
            if failed {
                break;
            }
        }
        // Release the reservation before another hit can take the idle lock.
        drop(guard);
        if self.auto_renew
            && let Some(bucket) = idle.get(&key)
        {
            self.renew_from_bucket(key, bucket);
        }
    }

    async fn cf_refill_reserved(
        &self,
        guard: RefillGuard<CfKey>,
        target: CfTarget,
        proxy_order: Option<Arc<[String]>>,
    ) {
        let key = guard.key;
        let budget = CF_POOL_MAX.min(self.pool_size);
        let idle = self.cf_idle.lock().await;
        if idle.get(&key).map_or(0, Vec::len) >= budget {
            drop(guard);
            return;
        }
        drop(idle);

        let Some(ws) = self.cf_connect_one(&target).await else {
            return;
        };

        let mut lock = self.cf_idle.lock().await;
        let bucket = lock.entry(key).or_default();

        // The bucket may have been filled while this connect was in flight;
        // dropping the surplus here closes its FD immediately.
        if bucket.len() < budget {
            debug!(
                "{} pool refilled DC{}{} via {}",
                target.tier.label(),
                target.dc,
                media_tag(target.is_media),
                target.domain
            );
            bucket.push(CfEntry {
                ws,
                created: Instant::now(),
                domain: target.domain,
                proxy_order,
                dst: target.dst,
                skip_tls_verify: target.skip_tls_verify,
                connect_timeout: target.connect_timeout,
                disable_tls: target.disable_tls,
            });
        }
        drop(guard);
    }

    /// Re-open one connection of `target`'s tier through the domain that last
    /// served this DC.
    ///
    /// The proxy tier is dialled with a single domain rather than the whole
    /// `--cf-domain` list; its `kwsN` record still gets the same second
    /// attempt as on the inline path.
    async fn cf_connect_one(&self, target: &CfTarget) -> Option<TgWsStream> {
        match target.tier {
            CfTier::Worker => {
                connect_cf_worker(
                    &target.domain,
                    &target.dst,
                    target.dc,
                    target.is_media,
                    target.skip_tls_verify,
                    target.connect_timeout,
                    self.runtime.outbound(),
                    CfDialOpts {
                        cf_ips: self.runtime.cf_ips(),
                        disable_tls: target.disable_tls,
                        fail_cooldown: self.runtime.cf_fail_cooldown(),
                    },
                    Some(&self.runtime.worker_quotas),
                )
                .await
            }
            CfTier::Proxy => connect_cf_proxy_record(
                &target.domain,
                target.skip_tls_verify,
                target.connect_timeout,
                self.runtime.outbound(),
                CfDialOpts {
                    cf_ips: self.runtime.cf_ips(),
                    disable_tls: target.disable_tls,
                    fail_cooldown: self.runtime.cf_fail_cooldown(),
                },
                self.runtime.cf_http_fallback,
            )
            .await
            .into_stream(),
        }
    }

    async fn connect_batch(
        &self,
        ip: &str,
        dc: u32,
        is_media: bool,
        skip_tls: bool,
        count: usize,
    ) -> Vec<TgWsStream> {
        let mut results = Vec::new();
        // Limit pool fill timeout to avoid blocking for too long.
        let timeout = Duration::from_secs(8);
        // Warm the pool fronted when --fronting-domain is set: a pooled
        // connection dialed with the real SNI would leak it to the network
        // the operator asked to hide it from (#111).
        let fronting_domain = self.runtime.fronting_domain();

        let mut attempts = stream::iter(0..count)
            .map(|_| {
                connect_ws_for_dc_with_outbound(
                    ip,
                    dc,
                    is_media,
                    skip_tls,
                    timeout,
                    self.runtime.outbound(),
                    fronting_domain,
                )
            })
            .buffer_unordered(POOL_CONNECT_CONCURRENCY);

        while let Some(attempt) = attempts.next().await {
            match attempt.ws {
                Some(ws) => results.push(ws),
                None => {
                    warn!(
                        "pool: failed to pre-connect DC{}{}",
                        dc,
                        media_tag(is_media)
                    );

                    break;
                }
            }
        }
        results
    }
}

#[cfg(test)]
mod tests;
