use tg_ws_proxy_rs::faketls::{
    ReplayCache, TLS_DIGEST_LEN, TLS_MAX_RECORD_PAYLOAD, TLS_RECORD_APPLICATION_DATA,
    TLS_RECORD_CHANGE_CIPHER_SPEC, TLS_RECORD_HANDSHAKE, build_faketls_client_hello,
    build_faketls_server_hello, drain_faketls_server_hello, faketls_mask, faketls_timestamp_fresh,
    parse_faketls_client_hello, parse_faketls_client_hello_signed, read_tls_appdata,
    sign_faketls_client_hello, write_tls_appdata,
};

const TLS_SERVER_RANDOM_OFFSET_IN_PACKET: usize = 11;

#[test]
fn tls_parser_accepts_the_padded_outbound_client_hello() {
    let hostname = "example.net";
    let mut hello = build_faketls_client_hello(hostname);
    sign_faketls_client_hello(&mut hello, &[0x42; 16]);
    assert_eq!(hello.len(), 517);

    let mut acceptor = rustls::server::Acceptor::default();
    acceptor.read_tls(&mut hello.as_slice()).unwrap();
    let accepted = acceptor
        .accept()
        .map_err(|(error, _)| error)
        .unwrap()
        .unwrap();
    let parsed = accepted.client_hello();
    assert_eq!(parsed.server_name(), Some(hostname));
    assert_eq!(
        parsed.alpn().unwrap().collect::<Vec<_>>(),
        [b"h2".as_slice(), b"http/1.1".as_slice()]
    );
}

#[test]
fn signed_client_hello_parses_hostname_and_auth() {
    // The inbound listener accepts only a ClientHello signed with the shared
    // secret and keeps the SNI hostname for domain validation.
    let secret = [0x2a; 16];
    let hostname = "www.yandex.ru";
    let mut hello = build_faketls_client_hello(hostname);

    sign_faketls_client_hello(&mut hello, &secret);

    let parsed = parse_faketls_client_hello(&hello, &secret).expect("valid FakeTLS hello");
    assert_eq!(parsed.hostname.as_deref(), Some(hostname));
    assert_eq!(parsed.session_id.len(), 32);
    assert_ne!(parsed.random, [0u8; TLS_DIGEST_LEN]);
}

#[test]
fn signed_client_hello_rejects_wrong_secret() {
    // A real-looking ClientHello with the wrong HMAC must be rejected before
    // any MTProto bytes are accepted.
    let good_secret = [0x11; 16];
    let bad_secret = [0x22; 16];
    let mut hello = build_faketls_client_hello("www.yandex.ru");

    sign_faketls_client_hello(&mut hello, &good_secret);

    assert!(parse_faketls_client_hello(&hello, &bad_secret).is_none());
}

#[test]
fn server_hello_contains_expected_fake_tls_records() {
    // Telegram clients expect the fake server response to look like a normal
    // TLS handshake before application data starts flowing.
    let secret = [0x33; 16];
    let mut client_hello = build_faketls_client_hello("www.yandex.ru");
    sign_faketls_client_hello(&mut client_hello, &secret);
    let parsed = parse_faketls_client_hello(&client_hello, &secret).unwrap();

    let server_hello = build_faketls_server_hello(&secret, &parsed);

    assert_eq!(server_hello[0], TLS_RECORD_HANDSHAKE);
    assert_eq!(
        server_hello[TLS_SERVER_RANDOM_OFFSET_IN_PACKET
            ..TLS_SERVER_RANDOM_OFFSET_IN_PACKET + TLS_DIGEST_LEN]
            .len(),
        TLS_DIGEST_LEN
    );

    let first_len = u16::from_be_bytes([server_hello[3], server_hello[4]]) as usize;
    let second = 5 + first_len;
    assert_eq!(server_hello[second], TLS_RECORD_CHANGE_CIPHER_SPEC);

    let second_len =
        u16::from_be_bytes([server_hello[second + 3], server_hello[second + 4]]) as usize;
    let third = second + 5 + second_len;
    assert_eq!(server_hello[third], TLS_RECORD_APPLICATION_DATA);
}

#[test]
fn client_hello_hostname_is_carried_in_the_sni_extension() {
    // The SNI is what a DPI box sees, so it must literally be the configured
    // camouflage domain — and survive a round trip through the parser.
    let secret = [0x44; 16];
    for hostname in ["www.yandex.ru", "a.example", "sub.domain.example.com"] {
        let mut hello = build_faketls_client_hello(hostname);
        sign_faketls_client_hello(&mut hello, &secret);

        assert!(
            hello
                .windows(hostname.len())
                .any(|w| w == hostname.as_bytes()),
            "hostname missing from the ClientHello wire bytes"
        );
        let parsed = parse_faketls_client_hello(&hello, &secret).expect("valid FakeTLS hello");
        assert_eq!(parsed.hostname.as_deref(), Some(hostname));
    }
}

#[test]
fn unsigned_client_hello_is_rejected() {
    // An unsigned hello still has a zeroed random field; it must not
    // accidentally authenticate.
    let hello = build_faketls_client_hello("www.yandex.ru");

    assert!(parse_faketls_client_hello(&hello, &[0x55; 16]).is_none());
}

#[test]
fn truncated_or_garbage_records_are_rejected() {
    let secret = [0x66; 16];
    let mut hello = build_faketls_client_hello("www.yandex.ru");
    sign_faketls_client_hello(&mut hello, &secret);

    assert!(parse_faketls_client_hello(&[], &secret).is_none());
    assert!(parse_faketls_client_hello(&hello[..hello.len() / 2], &secret).is_none());

    // Flipping a byte inside the record invalidates the HMAC.
    let mut tampered = hello.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(parse_faketls_client_hello(&tampered, &secret).is_none());
}

#[test]
fn server_hello_echoes_the_clients_session_id() {
    // Real TLS 1.3 servers echo the session id; a mismatch is an easy
    // fingerprint for a censor comparing our handshake against a real one.
    let secret = [0x77; 16];
    let mut client_hello = build_faketls_client_hello("www.yandex.ru");
    sign_faketls_client_hello(&mut client_hello, &secret);
    let parsed = parse_faketls_client_hello(&client_hello, &secret).unwrap();

    let server_hello = build_faketls_server_hello(&secret, &parsed);

    assert!(
        server_hello
            .windows(parsed.session_id.len())
            .any(|w| w == parsed.session_id),
        "ServerHello does not echo the client's session id"
    );
}

#[test]
fn server_hello_never_selects_a_grease_cipher_suite() {
    // Telegram clients put a GREASE value first; a ServerHello selecting it is
    // something no real server sends (RFC 8701) and a passive DPI fingerprint.
    // Record + handshake headers, version, random, session id length + 32 bytes.
    const CLIENT_SUITES_OFFSET: usize = 5 + 4 + 2 + 32 + 1 + 32 + 2;
    const SERVER_SUITE_OFFSET: usize = 5 + 4 + 2 + 32 + 1 + 32;
    let secret = [0x88; 16];
    let cases: [(&[[u8; 2]], [u8; 2]); 2] = [
        // GREASE replaces 0x1301, so the client's first real TLS 1.3 suite is 0x1302.
        (&[[0x7a, 0x7a]], [0x13, 0x02]),
        // No TLS 1.3 suite offered at all: fall back to TLS_AES_128_GCM_SHA256.
        (&[[0x0a, 0x0a], [0xc0, 0x2b], [0xc0, 0x2f]], [0x13, 0x01]),
    ];

    for (leading_suites, expected) in cases {
        let mut client_hello = build_faketls_client_hello("www.yandex.ru");
        for (i, suite) in leading_suites.iter().enumerate() {
            let at = CLIENT_SUITES_OFFSET + 2 * i;
            client_hello[at..at + 2].copy_from_slice(suite);
        }
        sign_faketls_client_hello(&mut client_hello, &secret);
        let parsed = parse_faketls_client_hello(&client_hello, &secret).unwrap();

        let server_hello = build_faketls_server_hello(&secret, &parsed);

        assert_eq!(
            server_hello[SERVER_SUITE_OFFSET..SERVER_SUITE_OFFSET + 2],
            expected,
            "client suites starting with {leading_suites:02x?}"
        );
    }
}

#[tokio::test]
async fn application_data_records_round_trip() {
    // Everything after the handshake is wrapped in TLS Application Data
    // records; payloads larger than one record must be split and rejoined.
    for payload_len in [
        1usize,
        100,
        TLS_MAX_RECORD_PAYLOAD,
        TLS_MAX_RECORD_PAYLOAD + 1,
    ] {
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();

        let mut wire = Vec::new();
        write_tls_appdata(&mut wire, &payload).await.unwrap();

        let mut reader = wire.as_slice();
        let mut received = Vec::new();
        let mut buf = vec![0u8; TLS_MAX_RECORD_PAYLOAD + 256];
        while received.len() < payload_len {
            let n = read_tls_appdata(&mut reader, &mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF at {} bytes", received.len());
            received.extend_from_slice(&buf[..n]);
        }

        assert_eq!(
            received, payload,
            "round trip failed for {payload_len} bytes"
        );
    }
}

#[tokio::test]
async fn reading_application_data_reports_a_clean_eof() {
    let mut reader: &[u8] = &[];
    let mut buf = [0u8; 64];

    assert_eq!(read_tls_appdata(&mut reader, &mut buf).await.unwrap(), 0);
}

#[tokio::test]
async fn server_handshake_drain_consumes_exactly_the_fake_handshake() {
    // The upstream FakeTLS probe has to stop draining at the end of the fake
    // handshake, leaving the first real Application Data byte for the caller.
    let secret = [0x88; 16];
    let mut client_hello = build_faketls_client_hello("www.yandex.ru");
    sign_faketls_client_hello(&mut client_hello, &secret);
    let parsed = parse_faketls_client_hello(&client_hello, &secret).unwrap();

    let mut stream = build_faketls_server_hello(&secret, &parsed);
    write_tls_appdata(&mut stream, b"payload after the handshake")
        .await
        .unwrap();

    let mut reader = stream.as_slice();
    assert!(drain_faketls_server_hello(&mut reader).await);

    let mut buf = vec![0u8; 256];
    let n = read_tls_appdata(&mut reader, &mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"payload after the handshake");
}

#[tokio::test]
async fn server_handshake_drain_fails_on_a_truncated_stream() {
    let mut reader: &[u8] = &[TLS_RECORD_HANDSHAKE, 0x03, 0x03, 0x00];

    assert!(!drain_faketls_server_hello(&mut reader).await);
}

#[test]
fn faketls_hello_carries_its_signing_time() {
    let secret = [7u8; 16];
    let mut hello = build_faketls_client_hello("example.com");
    sign_faketls_client_hello(&mut hello, &secret);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (_, timestamp) = parse_faketls_client_hello_signed(&hello, &secret).unwrap();
    assert!(now.abs_diff(u64::from(timestamp)) <= 2);
}

#[test]
fn faketls_time_window_is_two_minutes_each_way() {
    let now = 1_800_000_000u64;
    let at = |offset: i64| (now as i64 + offset) as u32;
    assert!(faketls_timestamp_fresh(at(0), now));
    assert!(faketls_timestamp_fresh(at(-120), now));
    assert!(faketls_timestamp_fresh(at(120), now));
    assert!(!faketls_timestamp_fresh(at(-121), now));
    assert!(!faketls_timestamp_fresh(at(121), now));
    assert!(!faketls_timestamp_fresh(0, now));
}

#[test]
fn replay_cache_rejects_a_repeat_until_the_window_passes() {
    let mut cache = ReplayCache::default();
    let start = std::time::Instant::now();
    let random = [1u8; 32];
    assert!(cache.first_seen(random, start));
    assert!(!cache.first_seen(random, start + std::time::Duration::from_secs(60)));
    assert!(cache.first_seen([2u8; 32], start));
    // 2 * 120 s + 1 s later the first entry has expired.
    assert!(cache.first_seen(random, start + std::time::Duration::from_secs(242)));
}

#[test]
fn replay_cache_forgets_the_oldest_when_full() {
    let mut cache = ReplayCache::with_capacity(2);
    let now = std::time::Instant::now();
    assert!(cache.first_seen([1u8; 32], now));
    assert!(cache.first_seen([2u8; 32], now));
    assert!(cache.first_seen([3u8; 32], now));
    // [1; 32] was pushed out to make room, [3; 32] is remembered.
    assert!(cache.first_seen([1u8; 32], now));
    assert!(!cache.first_seen([3u8; 32], now));
}

#[tokio::test]
async fn masking_relays_the_hello_and_the_rest_to_the_site() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site_port = site.local_addr().unwrap().port();
    let site_task = tokio::spawn(async move {
        let (mut conn, _) = site.accept().await.unwrap();
        let mut got = [0u8; 10];
        conn.read_exact(&mut got).await.unwrap();
        conn.write_all(b"site answer").await.unwrap();
        got
    });

    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front_addr = front.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (conn, _) = front.accept().await.unwrap();
        let (reader, writer) = conn.into_split();
        let outbound = tg_ws_proxy_rs::outbound::OutboundConnector::direct();
        faketls_mask(
            &outbound,
            "127.0.0.1",
            site_port,
            b"hello",
            reader,
            writer,
            IDLE,
        )
        .await;
    });

    let mut client = TcpStream::connect(front_addr).await.unwrap();
    client.write_all(b" rest").await.unwrap();
    let mut answer = [0u8; 11];
    client.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"site answer");
    assert_eq!(&site_task.await.unwrap(), b"hello rest");
    drop(client);
    proxy_task.await.unwrap();
}

/// The masking relay's idle timeout in tests that are not about it: long
/// enough that it never ends a test by itself.
const IDLE: std::time::Duration = std::time::Duration::from_secs(900);

/// A masking relay in front of a site run by `site`, returning the address
/// clients connect to and the relay task.
async fn masked_site<F, Fut>(
    idle: std::time::Duration,
    site: F,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>)
where
    F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    use tokio::net::TcpListener;

    let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site_port = site_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (conn, _) = site_listener.accept().await.unwrap();
        site(conn).await;
    });

    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front_addr = front.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        let (conn, _) = front.accept().await.unwrap();
        let (reader, writer) = conn.into_split();
        let outbound = tg_ws_proxy_rs::outbound::OutboundConnector::direct();
        faketls_mask(
            &outbound,
            "127.0.0.1",
            site_port,
            b"hello",
            reader,
            writer,
            idle,
        )
        .await;
    });
    (front_addr, relay)
}

#[tokio::test]
async fn masking_ends_when_the_site_closes_while_the_client_stays_open() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (addr, relay) = masked_site(IDLE, |mut conn| async move {
        let mut hello = [0u8; 5];
        conn.read_exact(&mut hello).await.unwrap();
        conn.write_all(b"bye").await.unwrap();
        // The site closes; the client below never closes its sending side.
    })
    .await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer))
        .await
        .expect("the client gets EOF after the site closes")
        .unwrap();
    assert_eq!(answer, b"bye");
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .expect("the relay ends although the client is still connected")
        .unwrap();
    // The client kept its side open until here.
    drop(client);
}

#[tokio::test]
async fn masking_lets_the_site_answer_after_the_client_stops_sending() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (addr, relay) = masked_site(IDLE, |mut conn| async move {
        // Answer only once the client has sent everything.
        let mut request = Vec::new();
        conn.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"hello request");
        tokio::time::sleep(Duration::from_millis(100)).await;
        conn.write_all(b"answer").await.unwrap();
    })
    .await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(b" request").await.unwrap();
    client.shutdown().await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer, b"answer");
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn masking_closes_a_connection_idle_on_both_sides() {
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt;

    let (addr, relay) = masked_site(Duration::from_millis(300), |mut conn| async move {
        // Read the hello, then stay connected without a word.
        let mut hello = [0u8; 5];
        conn.read_exact(&mut hello).await.unwrap();
        let _ = conn.read_to_end(&mut Vec::new()).await;
    })
    .await;

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer))
        .await
        .expect("the relay closes an idle connection")
        .unwrap();
    assert!(answer.is_empty());
    assert!(started.elapsed() >= Duration::from_millis(250));
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn masking_keeps_an_idle_connection_when_the_timeout_is_zero() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let (addr, relay) = masked_site(Duration::ZERO, |mut conn| async move {
        let mut hello = [0u8; 5];
        conn.read_exact(&mut hello).await.unwrap();
        let _ = conn.read_to_end(&mut Vec::new()).await;
    })
    .await;

    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!relay.is_finished());
    relay.abort();
    drop(client);
}
