//! An offline DC for the disposable Colima network. It only understands
//! req_pq_multi and deterministic echo packets. Never use real accounts.
use cipher::StreamCipher;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::{
    fs, io,
    sync::Arc,
    time::{Duration, Instant},
};
use tg_ws_proxy_rs::{crypto::*, outbound::OutboundConnector, relay::*};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{WebSocketStream, accept_hdr_async};
use tungstenite::{
    Message,
    handshake::server::{Request, Response},
};

type Socket = WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn worker(mut ws: Socket) -> Result<()> {
    let mut dc = OutboundConnector::direct()
        .connect("172.30.99.10", 443, Duration::from_secs(2))
        .await?;
    let mut buf = vec![0; 4096];
    loop {
        tokio::select! {
            msg = ws.next() => {
                let Some(Ok(Message::Binary(data))) = msg else { break };
                require(data.len() <= 16384, "oversized Worker frame")?;
                dc.write_all(&data).await?;
            }
            n = dc.read(&mut buf) => {
                let n = n?;
                if n == 0 { break; }
                ws.send(Message::Binary(buf[..n].to_vec())).await?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn answer(tcp: TcpStream, acceptor: TlsAcceptor) -> Result<()> {
    let tls = acceptor.accept(tcp).await?;
    let name = tls.get_ref().1.server_name().unwrap_or_default().to_owned();
    let mut ws = accept_hdr_async(tls, |req: &Request, mut resp: Response| {
        if req.headers().contains_key("sec-websocket-protocol") {
            resp.headers_mut()
                .insert("sec-websocket-protocol", "binary".parse().unwrap());
        }
        Ok(resp)
    })
    .await?;
    if name == "worker.relay.test" {
        return worker(ws).await;
    }
    let Some(Ok(Message::Binary(data))) = ws.next().await else {
        return Ok(());
    };
    let (mut decrypt, mut encrypt) = build_raw_ciphers(data.as_slice().try_into()?);
    while let Some(Ok(Message::Binary(mut msg))) = ws.next().await {
        decrypt.apply_keystream(&mut msg);
        if msg.len() == 44 && msg[24..28] == 0xbe7e8ef1u32.to_le_bytes() {
            msg.resize(60, 0);
            msg[..4].copy_from_slice(&56u32.to_le_bytes());
            msg[20..24].copy_from_slice(&36u32.to_le_bytes());
            msg[24..28].copy_from_slice(&0x05162463u32.to_le_bytes());
            // A successful WebSocket upgrade with a non-matching nonce.
            if name == "kws4-1.web.telegram.org" {
                msg[28] ^= 1;
            }
        }
        encrypt.apply_keystream(&mut msg);
        ws.send(Message::Binary(msg)).await?;
    }
    Ok(())
}

async fn dc() -> Result<()> {
    let mut names = vec!["worker.relay.test".to_owned()];
    for dc in DCS {
        names.push(Exit::Direct.domain(dc));
        for zone in tg_ws_proxy_rs::default_domains::fallback_domains() {
            names.push(Exit::Community(zone).domain(dc));
        }
    }
    let cert = rcgen::generate_simple_self_signed(names)?;
    let der = cert.serialize_der()?;
    fs::write("/public/dc.der", &der)?;
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(der)],
            PrivatePkcs8KeyDer::from(cert.serialize_private_key_der()).into(),
        )?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("0.0.0.0:443").await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        tokio::spawn(answer(tcp, acceptor.clone()));
    }
}
async fn media() -> Result<()> {
    let start = Instant::now();
    let mut sock = OutboundConnector::direct()
        .connect("127.0.0.1", 1443, Duration::from_secs(2))
        .await?;
    let (init, mut enc, mut dec) =
        generate_client_handshake(&[0x11; 16], -2, ProtoTag::PaddedIntermediate);
    sock.write_all(&init).await?;
    for n in [64, 1_200_000, 256] {
        let mut data = vec![0; n + 4];
        data[..4].copy_from_slice(&(n as u32).to_le_bytes());
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut data[4..]);
        let mut wire = data.clone();
        enc.apply_keystream(&mut wire);
        sock.write_all(&wire).await?;
        sock.read_exact(&mut wire).await?;
        dec.apply_keystream(&mut wire);
        require(wire == data, "media corruption")?;
        println!("{n} byte echo verified after {:?}", start.elapsed());
    }
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    tg_ws_proxy_rs::server::install_crypto_provider();
    match std::env::args().nth(1).as_deref() {
        Some("dc") => dc().await,
        Some("media") => tokio::time::timeout(Duration::from_secs(35), media()).await?,
        _ => Err(io::Error::other("expected dc or media").into()),
    }
}
