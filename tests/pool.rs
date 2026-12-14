use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

use tg_ws_proxy_rs::config::Config;
use tg_ws_proxy_rs::outbound::OutboundConnector;
use tg_ws_proxy_rs::pool::{CfTarget, CfTier, WsPool};
use tg_ws_proxy_rs::runtime::Runtime;

mod common;

use common::{await_proxy_requests, rejecting_http_proxy, rejecting_http_proxy_requests};

fn pool_with_outbound(pool_size: usize, outbound: OutboundConnector) -> Arc<WsPool> {
    Arc::new(WsPool::with_runtime(
        pool_size,
        Duration::from_secs(55),
        Arc::new(Runtime::new(outbound)),
    ))
}

#[tokio::test]
async fn an_empty_pool_misses_and_lets_the_caller_connect_directly() {
    let pool = pool_with_outbound(0, OutboundConnector::direct());

    let hit = pool.get(2, false, "203.0.113.10", false, true).await;

    assert!(hit.is_none());
}

#[tokio::test]
async fn pool_refill_dials_through_the_outbound_connector() {
    // A miss schedules a background refill; with an unreachable upstream it
    // must give up rather than spin, and it must honour the outbound proxy.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let outbound =
        OutboundConnector::from_config(Some(&format!("http://{proxy_addr}")), None, false).unwrap();
    let pool = pool_with_outbound(1, outbound);

    assert!(
        pool.get(2, false, "203.0.113.10", false, true)
            .await
            .is_none()
    );

    let requests = await_proxy_requests(proxy_task).await;
    assert!(
        requests[0].starts_with("CONNECT 203.0.113.10:443 HTTP/1.1"),
        "unexpected refill target: {requests:?}"
    );
}

#[tokio::test]
async fn a_hit_during_a_direct_refill_is_also_replaced() {
    hit_during_refill(true, "203.0.113.10").await;
}

#[tokio::test]
async fn a_follow_up_refill_uses_the_latest_route_to_the_dc() {
    hit_during_refill(true, "203.0.113.11").await;
}

#[tokio::test]
async fn a_cooldown_during_a_direct_refill_vetoes_the_next_dial() {
    hit_during_refill(false, "203.0.113.10").await;
}

#[allow(clippy::result_large_err)] // tungstenite's server handshake callback
async fn hit_during_refill(allow_refill: bool, next_target: &str) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    common::install_rustls_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["kws2.web.telegram.org".into()]).unwrap();
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.serialize_der().unwrap().into()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upgrade = async |mut socket: TcpStream, target: &str| {
        let request = common::read_http_connect_request(&mut socket).await;
        assert!(
            request.starts_with(&format!("CONNECT {target}:443 ")),
            "{request}"
        );
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        tokio_tungstenite::accept_hdr_async(
            tls,
            |_: &tungstenite::handshake::server::Request,
             mut response: tungstenite::handshake::server::Response| {
                response
                    .headers_mut()
                    .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                Ok(response)
            },
        )
        .await
        .unwrap()
    };
    let config = Config::try_parse_from([
        "test",
        "--dc-ip",
        "2:203.0.113.10",
        "--pinned-media-upstream",
        "tcp",
        "--danger-accept-invalid-certs",
    ])
    .unwrap();
    let outbound =
        OutboundConnector::from_config(Some(&format!("http://{addr}")), None, false).unwrap();
    let pool = pool_with_outbound(2, outbound);
    let initial_target = "203.0.113.10";
    let take = |refill| pool.get(2, false, initial_target, true, refill);
    tokio::time::timeout(common::TASK_TIMEOUT, async {
        let ((), _warm) = tokio::join!(pool.warmup(&config), async {
            [
                upgrade(listener.accept().await.unwrap().0, initial_target).await,
                upgrade(listener.accept().await.unwrap().0, initial_target).await,
            ]
        });
        let _first = take(true).await.unwrap();
        // The refill has counted one free slot and is blocked on CONNECT.
        let (dial, _) = listener.accept().await.unwrap();
        let _second = pool
            .get(2, false, next_target, true, allow_refill)
            .await
            .unwrap();
        let _replacement = upgrade(dial, initial_target).await;
        if allow_refill {
            let _extra = upgrade(listener.accept().await.unwrap().0, next_target).await;
        } else {
            // The refill task holds the only other Arc until it exits.
            while Arc::strong_count(&pool) > 1 {
                tokio::select! {
                    _ = listener.accept() => panic!("refilled during cooldown"),
                    _ = tokio::task::yield_now() => {}
                }
            }
            assert!(take(false).await.is_some());
            assert!(take(false).await.is_none());
        }
    })
    .await
    .expect("refill did not complete");
}

#[tokio::test]
async fn warmup_gives_up_on_unreachable_dcs_instead_of_hanging() {
    // `connect_batch` abandons a bucket after the first completed failure and
    // cancels the other in-flight work. The bounded parallel fill can start
    // two attempts per bucket; each tries both Telegram hostnames, so one DC
    // costs at most 2 buckets × 2 attempts × 2 records = 8 CONNECTs rather
    // than `--pool-size` unbounded attempts.
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let config = Config::try_parse_from([
        "tg-ws-proxy",
        "--dc-ip",
        "2:203.0.113.10",
        "--outbound-proxy",
        &format!("http://{proxy_addr}"),
        "--no-outbound-proxy",
        "--no-proxy",
        "",
    ])
    .unwrap();
    let pool = pool_with_outbound(4, config.outbound_connector().unwrap());

    tokio::time::timeout(Duration::from_secs(10), pool.warmup(&config))
        .await
        .expect("warmup should not hang on an unreachable DC");

    let requests = await_proxy_requests(proxy_task).await;
    assert!(
        (4..=8).contains(&requests.len()),
        "warmup exceeded the bounded two-attempt budget per bucket: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with("CONNECT 203.0.113.10:443 HTTP/1.1")),
        "warmup dialled something other than the configured DC IP: {requests:?}"
    );

    // Nothing was pooled, so a subsequent get still misses.
    assert!(
        pool.get(2, false, "203.0.113.10", false, true)
            .await
            .is_none()
    );
}

// ─── Cloudflare tiers ────────────────────────────────────────────────────────

fn worker_target(domain: &str) -> CfTarget {
    CfTarget {
        tier: CfTier::Worker,
        dc: 2,
        is_media: false,
        dst: "149.154.167.51".to_string(),
        domain: domain.to_string(),
        skip_tls_verify: false,
        connect_timeout: Duration::from_secs(2),
        disable_tls: false,
    }
}

#[tokio::test]
async fn a_cf_tier_that_was_never_primed_misses_without_dialling() {
    // The routing path asks the pool before it knows which domain it will
    // use, so a miss has to be free — no connect, nothing to build.
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let outbound =
        OutboundConnector::from_config(Some(&format!("http://{proxy_addr}")), None, false).unwrap();
    let pool = pool_with_outbound(1, outbound);

    assert!(pool.cf_get(CfTier::Worker, 2, false).await.is_none());
    assert!(pool.cf_get(CfTier::Proxy, 2, false).await.is_none());

    assert!(
        tokio::time::timeout(Duration::from_millis(200), proxy_task)
            .await
            .is_err(),
        "a pool miss must not dial anything"
    );
}

#[tokio::test]
async fn cf_prefetch_reopens_the_worker_through_the_outbound_connector() {
    let (proxy_addr, proxy_task) = rejecting_http_proxy_requests().await;
    let outbound =
        OutboundConnector::from_config(Some(&format!("http://{proxy_addr}")), None, false).unwrap();
    let pool = pool_with_outbound(1, outbound);

    let mut target = worker_target("worker-prefetch.example.dev");
    target.disable_tls = true;
    pool.cf_prefetch(target);

    let requests = await_proxy_requests(proxy_task).await;
    assert_eq!(
        requests.len(),
        1,
        "a prefetch opens exactly one spare tunnel: {requests:?}"
    );
    assert!(
        requests[0].starts_with("CONNECT worker-prefetch.example.dev:80 HTTP/1.1"),
        "unexpected prefetch target: {requests:?}"
    );
}

#[tokio::test]
async fn cf_prefetch_does_nothing_when_pooling_is_disabled() {
    // --pool-size 0 turns pooling off for the Cloudflare tiers too, rather
    // than quietly keeping one connection per DC open on someone else's
    // Worker quota.
    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let outbound =
        OutboundConnector::from_config(Some(&format!("http://{proxy_addr}")), None, false).unwrap();
    let pool = pool_with_outbound(0, outbound);

    pool.cf_prefetch(worker_target("worker-disabled.example.dev"));

    assert!(
        tokio::time::timeout(Duration::from_millis(200), proxy_task)
            .await
            .is_err(),
        "pooling is disabled, so nothing should be dialled"
    );
}
