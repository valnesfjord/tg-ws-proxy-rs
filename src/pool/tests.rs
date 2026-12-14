use super::*;

#[test]
fn direct_refill_is_reserved_before_a_task_can_be_spawned() {
    let pool = WsPool::new(4, Duration::from_secs(60));
    let key = (2, true);

    let _guard = RefillGuard::reserve(&pool.refilling, key).unwrap();
    for _ in 0..1_000 {
        assert!(RefillGuard::reserve(&pool.refilling, key).is_none());
    }
    assert_eq!(pool.refilling.lock().unwrap().len(), 1);
}

#[test]
fn cloudflare_refill_is_reserved_before_a_task_can_be_spawned() {
    let pool = WsPool::new(4, Duration::from_secs(60));
    let key = (CfTier::Worker, 2, true);

    let _guard = RefillGuard::reserve(&pool.cf_refilling, key).unwrap();
    for _ in 0..1_000 {
        assert!(RefillGuard::reserve(&pool.cf_refilling, key).is_none());
    }
    assert_eq!(pool.cf_refilling.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_direct_miss_burst_spawns_one_refill_task() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));

    for _ in 0..1_000 {
        pool.schedule_refill((2, true));
    }

    assert_eq!(pool.refill_task_spawns.load(Ordering::Relaxed), 1);
}

#[test]
fn unpolled_refills_release_their_reservations_on_shutdown() {
    let pool = renewing_pool(1, Duration::from_secs(60));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        pool.get(2, false, "203.0.113.10", false, true).await;
        pool.cf_prefetch(worker_target());
        pool.schedule_renewal_at((2, false), in_ms(60_000));
    });
    drop(runtime);
    assert!(pool.refilling.lock().unwrap().is_empty());
    assert!(pool.cf_refilling.lock().unwrap().is_empty());
    assert!(pool.renewing.lock().unwrap().is_empty());
}

fn worker_target() -> CfTarget {
    CfTarget {
        tier: CfTier::Worker,
        dc: 2,
        is_media: true,
        dst: "149.154.167.51".to_string(),
        domain: "worker.example".to_string(),
        skip_tls_verify: false,
        connect_timeout: Duration::from_secs(1),
        disable_tls: false,
    }
}

fn renewing_pool(pool_size: usize, max_age: Duration) -> Arc<WsPool> {
    Arc::new(WsPool::new(pool_size, max_age).with_auto_renew(true))
}

fn in_ms(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

#[tokio::test]
async fn renewal_drops_expired_entries_and_respects_a_new_veto() {
    let pool = renewing_pool(1, Duration::from_secs(1));
    let key = (2, false);
    let (ws, _server) = local_ws().await;
    pool.idle.lock().await.insert(
        key,
        Bucket {
            entries: vec![PoolEntry {
                ws,
                created: Instant::now() - Duration::from_secs(3),
            }],
            refill: Some(DirectTarget {
                ip: "203.0.113.10".into(),
                skip_tls: false,
            }),
        },
    );
    pool.schedule_renewal_at(key, in_ms(10));
    pool.idle.lock().await.get_mut(&key).unwrap().refill = None;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !pool.idle.lock().await[&key].entries.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(pool.refill_task_spawns.load(Ordering::Relaxed), 1);
    assert!(pool.refilling.lock().unwrap().is_empty());
    assert!(pool.renewing.lock().unwrap().is_empty());
}

#[tokio::test]
async fn renewal_is_off_unless_enabled() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));

    pool.schedule_renewal_at((2, false), in_ms(50));
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 0);
    assert!(pool.renewing.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pool_of_size_zero_is_never_renewed() {
    let pool = renewing_pool(0, Duration::from_secs(60));

    pool.schedule_renewal_at((2, false), in_ms(50));
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_renewal_timer_does_not_keep_the_pool_alive() {
    let pool = renewing_pool(4, Duration::from_secs(60));
    let weak = Arc::downgrade(&pool);

    pool.schedule_renewal_at((2, false), in_ms(60_000));
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);
    // Let the timer task start and go to sleep.
    tokio::task::yield_now().await;

    drop(pool);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn a_renewal_timer_ends_without_dialling_once_the_pool_is_gone() {
    let pool = renewing_pool(4, Duration::from_secs(60));
    let weak = Arc::downgrade(&pool);
    pool.schedule_renewal_at((2, false), in_ms(50));
    drop(pool);

    // Past the timer's wake-up: nothing has brought the pool back.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn repeated_renewals_of_one_bucket_keep_one_timer() {
    let pool = renewing_pool(4, Duration::from_secs(60));

    for _ in 0..1_000 {
        pool.schedule_renewal_at((2, false), in_ms(60_000));
    }
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);

    // Another bucket, or the media bucket of the same DC, has its own timer.
    pool.schedule_renewal_at((2, true), in_ms(60_000));
    pool.schedule_renewal_at((4, false), in_ms(60_000));
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 3);
    assert_eq!(pool.renewing.lock().unwrap().len(), 3);
}

/// A WebSocket to a local server that keeps it open, for a pool entry.
async fn local_ws() -> (TgWsStream, tokio::task::JoinHandle<()>) {
    use tokio::net::TcpListener;
    use tokio_tungstenite::{MaybeTlsStream, accept_async, client_async};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        let _ = ws.next().await;
    });
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (ws, _) = client_async("ws://127.0.0.1", MaybeTlsStream::Plain(stream))
        .await
        .unwrap();
    (ws, server)
}

/// One slot, `max_age` 2 s.  The first timer is due at 3 s; at 1.7 s the
/// slot already holds a fresh connection (refilled after a hit), and the
/// renewal for it is skipped because the old timer still sleeps.  When the
/// old timer fires, the refill finds the bucket full; it must still leave
/// exactly one timer for the fresh connection.
#[tokio::test]
async fn an_old_timer_firing_on_a_fresh_full_bucket_leaves_one_next_timer() {
    let max_age = Duration::from_secs(2);
    let pool = renewing_pool(1, max_age);
    let key = (2, false);
    let start = Instant::now();

    pool.schedule_renewal_at((2, false), start + max_age + RENEW_AFTER_EXPIRY);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);

    tokio::time::sleep(Duration::from_millis(1_700)).await;
    let (ws, _server) = local_ws().await;
    let bucket = Bucket {
        entries: vec![PoolEntry {
            ws,
            created: Instant::now(),
        }],
        refill: Some(DirectTarget {
            ip: "203.0.113.10".into(),
            skip_tls: false,
        }),
    };
    pool.renew_from_bucket(key, &bucket);
    pool.idle.lock().await.insert(key, bucket);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);

    // Past the old timer (3 s) and its refill, well before the fresh
    // connection's own deadline (1.7 + 2 + 1 = 4.7 s).
    tokio::time::sleep_until(tokio::time::Instant::from_std(
        start + Duration::from_millis(3_400),
    ))
    .await;
    assert_eq!(pool.refill_task_spawns.load(Ordering::Relaxed), 1);
    assert_eq!(pool.idle.lock().await[&key].entries.len(), 1);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 2);
    assert_eq!(
        pool.renewing.lock().unwrap().iter().collect::<Vec<_>>(),
        [&key]
    );
}

#[tokio::test]
async fn a_cloudflare_prefetch_burst_spawns_one_refill_task() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));

    for _ in 0..1_000 {
        pool.cf_prefetch(worker_target());
    }

    assert_eq!(pool.cf_refill_task_spawns.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_proxy_spare_with_an_old_domain_order_is_discarded() {
    use tokio::net::TcpListener;
    use tokio_tungstenite::{MaybeTlsStream, accept_async, client_async};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        ws.next().await
    });
    let pool = Arc::new(WsPool::new(0, Duration::from_secs(60)));
    let stream = pool
        .runtime()
        .outbound()
        .connect("127.0.0.1", addr.port(), Duration::from_secs(1))
        .await
        .unwrap();
    let (ws, _) = client_async("ws://127.0.0.1", MaybeTlsStream::Plain(stream))
        .await
        .unwrap();

    let key = (CfTier::Proxy, 2, false);
    let old = ["a.example".to_string(), "b.example".to_string()];
    let current = [old[1].clone(), old[0].clone()];
    pool.cf_idle.lock().await.insert(
        key,
        vec![CfEntry {
            ws,
            created: Instant::now(),
            domain: "kws2.a.example".to_string(),
            proxy_order: Some(Arc::from(old)),
            dst: String::new(),
            skip_tls_verify: false,
            connect_timeout: Duration::from_secs(1),
            disable_tls: true,
        }],
    );
    assert!(
        pool.cf_get_for_order(CfTier::Proxy, 2, false, Some(&current))
            .await
            .is_none()
    );
    assert!(pool.cf_idle.lock().await[&key].is_empty());
    server.await.unwrap();
}
