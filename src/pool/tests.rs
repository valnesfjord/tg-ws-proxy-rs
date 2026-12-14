use super::*;

#[test]
fn direct_refill_is_reserved_before_a_task_can_be_spawned() {
    let pool = WsPool::new(4, Duration::from_secs(60));
    let key = (2, true);

    assert!(pool.reserve_refill(key));
    for _ in 0..1_000 {
        assert!(!pool.reserve_refill(key));
    }
    assert_eq!(pool.refilling.lock().unwrap().len(), 1);
}

#[test]
fn cloudflare_refill_is_reserved_before_a_task_can_be_spawned() {
    let pool = WsPool::new(4, Duration::from_secs(60));
    let key = (CfTier::Worker, 2, true);

    assert!(pool.reserve_cf_refill(key));
    for _ in 0..1_000 {
        assert!(!pool.reserve_cf_refill(key));
    }
    assert_eq!(pool.cf_refilling.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_direct_miss_burst_spawns_one_refill_task() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));

    for _ in 0..1_000 {
        pool.schedule_refill(2, true, "203.0.113.10", false);
    }

    assert_eq!(pool.refill_task_spawns.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_warm_bucket_is_refilled_once_its_connections_expire() {
    let pool = Arc::new(WsPool::new(4, Duration::from_millis(50)));

    pool.schedule_renewal(2, false, "203.0.113.10", false);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);
    assert_eq!(pool.refill_task_spawns.load(Ordering::Relaxed), 0);

    // max_age (50 ms) + RENEW_AFTER_EXPIRY (1 s), with a margin.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert_eq!(pool.refill_task_spawns.load(Ordering::Relaxed), 1);
    // The timer gave its slot back, so the bucket can be renewed again.
    assert!(pool.renewing.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_renewal_timer_does_not_keep_the_pool_alive() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));
    let weak = Arc::downgrade(&pool);

    pool.schedule_renewal(2, false, "203.0.113.10", false);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);
    // Let the timer task start and go to sleep.
    tokio::task::yield_now().await;

    drop(pool);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn a_renewal_timer_ends_without_dialling_once_the_pool_is_gone() {
    let pool = Arc::new(WsPool::new(4, Duration::from_millis(50)));
    let weak = Arc::downgrade(&pool);
    pool.schedule_renewal(2, false, "203.0.113.10", false);
    drop(pool);

    // Past the timer's wake-up: nothing has brought the pool back.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn repeated_renewals_of_one_bucket_keep_one_timer() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));

    for _ in 0..1_000 {
        pool.schedule_renewal(2, false, "203.0.113.10", false);
    }
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 1);

    // Another bucket, or the media bucket of the same DC, has its own timer.
    pool.schedule_renewal(2, true, "203.0.113.10", false);
    pool.schedule_renewal(4, false, "203.0.113.20", false);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 3);
    assert_eq!(pool.renewing.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_pool_of_size_zero_is_never_renewed() {
    let pool = Arc::new(WsPool::new(0, Duration::from_millis(50)));

    pool.schedule_renewal(2, false, "203.0.113.10", false);
    assert_eq!(pool.renewal_spawns.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_cloudflare_prefetch_burst_spawns_one_refill_task() {
    let pool = Arc::new(WsPool::new(4, Duration::from_secs(60)));

    for _ in 0..1_000 {
        pool.cf_prefetch(CfTarget {
            tier: CfTier::Worker,
            dc: 2,
            is_media: true,
            dst: "149.154.167.51".to_string(),
            domain: "worker.example".to_string(),
            skip_tls_verify: false,
            connect_timeout: Duration::from_secs(1),
            disable_tls: false,
        });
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
