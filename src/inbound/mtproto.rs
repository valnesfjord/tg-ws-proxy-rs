//! The MTProto listener: MTProxy-secret obfuscation, optionally inside
//! FakeTLS camouflage (`--listen-faketls-domain`).
//!
//! A client that fails the secret check is drained rather than closed, so a
//! scanner cannot tell a wrong guess from a slow server by when the
//! connection ends.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf as TcpReader, OwnedWriteHalf as TcpWriter};
use tracing::debug;

use super::{
    ClientReader, ClientWriter, Inbound, Link, MtprotoTransport, PendingData, Reject, Session,
};
use crate::config::Config;
use crate::crypto::{build_client_ciphers, parse_handshake};
use crate::faketls::{
    FakeTlsClientHello, ReplayCache, TLS_MAX_RECORD_PAYLOAD, TLS_READ_HEADROOM,
    TLS_RECORD_APPLICATION_DATA, TLS_RECORD_CHANGE_CIPHER_SPEC, TLS_RECORD_HANDSHAKE,
    build_faketls_server_hello, faketls_timestamp_fresh, parse_faketls_client_hello_signed,
    read_tls_record_bytes,
};

pub(crate) struct MtProto;

impl Inbound for MtProto {
    const NAME: &'static str = "MTProto";

    async fn handshake(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        config: &Config,
        runtime: &crate::runtime::Runtime,
    ) -> Result<Session, Reject> {
        let label = peer;
        let secrets = config.normalized_secrets();
        let faketls_domain = config.normalized_listen_faketls_domain();
        let (mut reader, mut writer) = stream.into_split();

        let (init, pending) = match read_inbound_handshake(
            label,
            &mut reader,
            &mut writer,
            secrets,
            faketls_domain.map(|domain| {
                (
                    domain,
                    runtime.faketls_replays(config.faketls_replay_cache_size),
                )
            }),
        )
        .await
        {
            Ok(handshake) => handshake,
            Err(NotOurs::Mask(sent)) if config.faketls_mask => {
                return Err(Reject::Mask {
                    reader,
                    writer,
                    sent,
                    domain: faketls_domain.unwrap_or_default().to_string(),
                });
            }
            Err(NotOurs::Mask(_) | NotOurs::Close) => return Err(Reject::Close),
        };
        let faketls = faketls_domain.is_some();
        let reader = ClientReader::new(reader, faketls.then_some(pending));
        let writer = ClientWriter::new(writer, faketls);

        let Some((info, secret)) = secrets
            .iter()
            .find_map(|secret| parse_handshake(&init, secret).map(|i| (i, secret.as_slice())))
        else {
            debug!(
                "[{}] bad handshake (wrong secret or reserved prefix)",
                label
            );
            return Err(Reject::Drain(reader, writer));
        };

        // The index comes back unsigned; -32768 has no positive counterpart
        // to negate, and names no DC anyway.
        let Ok(dc) = i16::try_from(info.dc_id) else {
            debug!("[{}] DC index out of range: {}", label, info.dc_id);
            return Err(Reject::Close);
        };
        let dc_idx = if info.is_media { -dc } else { dc };
        Ok(Session::mtproto(
            reader,
            writer,
            MtprotoTransport {
                dc_idx,
                proto: info.proto,
                obfuscation: Some(build_client_ciphers(&info.prekey_and_iv, secret)),
            },
        ))
    }

    /// One `tg://proxy` link per secret, the primary one first.
    fn links(&self, addr: SocketAddr, config: &Config) -> Vec<Link> {
        let host = config.link_host();
        std::iter::once(config.primary_secret())
            .chain(config.secrets.iter().skip(1).map(String::as_str))
            .map(|secret| Link {
                inbound: Self::NAME,
                label: "Telegram",
                url: format!(
                    "tg://proxy?server={}&port={}&secret={}",
                    host,
                    addr.port(),
                    config.link_secret_for(secret)
                ),
            })
            .collect()
    }
}

/// Why a client handshake did not produce a session.
enum NotOurs {
    /// Close the connection.
    Close,
    /// A TLS hello that is not a fresh one signed with our secret: hand it,
    /// with these bytes already read, to the real FakeTLS site.
    Mask(Vec<u8>),
}

async fn read_inbound_handshake(
    label: SocketAddr,
    reader: &mut TcpReader,
    writer: &mut TcpWriter,
    secrets: &[Vec<u8>],
    faketls: Option<(&str, &Mutex<ReplayCache>)>,
) -> Result<([u8; 64], PendingData), NotOurs> {
    if let Some((domain, replays)) = faketls {
        return accept_inbound_faketls(label, reader, writer, secrets, domain, replays).await;
    }

    let mut handshake_buf = [0u8; 64];
    match reader.read_exact(&mut handshake_buf).await {
        Ok(_) => Ok((handshake_buf, PendingData::default())),
        Err(e) => {
            debug!("[{}] read handshake: {}", label, e);
            Err(NotOurs::Close)
        }
    }
}

async fn accept_inbound_faketls(
    label: SocketAddr,
    reader: &mut TcpReader,
    writer: &mut TcpWriter,
    secrets: &[Vec<u8>],
    expected_domain: &str,
    replays: &Mutex<ReplayCache>,
) -> Result<([u8; 64], PendingData), NotOurs> {
    let Some(record) = read_tls_record_bytes(reader, TLS_MAX_RECORD_PAYLOAD + TLS_READ_HEADROOM)
        .await
        .ok()
        .flatten()
    else {
        return Err(NotOurs::Close);
    };
    if record[0] != TLS_RECORD_HANDSHAKE {
        debug!("[{}] FakeTLS listener got a non-TLS first record", label);
        return Err(NotOurs::Close);
    }

    let Some(((hello, timestamp), matched_secret)) = secrets.iter().find_map(|secret| {
        parse_faketls_client_hello_signed(&record, secret).map(|signed| (signed, secret))
    }) else {
        debug!(
            "[{}] FakeTLS hello not signed with a secret: rejected",
            label
        );
        return Err(NotOurs::Mask(record));
    };

    if hello.hostname.as_deref() != Some(expected_domain) {
        debug!(
            "[{}] FakeTLS SNI mismatch: got {:?}, expected {}: rejected",
            label, hello.hostname, expected_domain
        );
        return Err(NotOurs::Mask(record));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    if !faketls_timestamp_fresh(timestamp, now) {
        debug!(
            "[{}] FakeTLS hello signed {}s away from now: rejected",
            label,
            now.abs_diff(u64::from(timestamp))
        );
        return Err(NotOurs::Mask(record));
    }

    if !replays
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .first_seen(hello.random, Instant::now())
    {
        debug!("[{}] FakeTLS hello replayed: rejected", label);
        return Err(NotOurs::Mask(record));
    }

    finish_inbound_faketls(label, reader, writer, matched_secret, &hello)
        .await
        .ok_or(NotOurs::Close)
}

async fn finish_inbound_faketls(
    label: SocketAddr,
    reader: &mut TcpReader,
    writer: &mut TcpWriter,
    matched_secret: &[u8],
    hello: &FakeTlsClientHello,
) -> Option<([u8; 64], PendingData)> {
    let server_hello = build_faketls_server_hello(matched_secret, hello);
    if let Err(e) = writer.write_all(&server_hello).await {
        debug!("[{}] write FakeTLS ServerHello: {}", label, e);
        return None;
    }

    let mut handshake_buf = [0u8; 64];
    let mut filled = 0;
    while filled < handshake_buf.len() {
        let record = read_tls_record_bytes(reader, TLS_MAX_RECORD_PAYLOAD + TLS_READ_HEADROOM)
            .await
            .ok()??;
        let record_type = record[0];
        let payload_len = record.len() - 5;
        if record_type == TLS_RECORD_CHANGE_CIPHER_SPEC {
            continue;
        }
        if record_type != TLS_RECORD_APPLICATION_DATA || payload_len == 0 {
            return None;
        }
        let take = std::cmp::min(payload_len, handshake_buf.len() - filled);
        handshake_buf[filled..filled + take].copy_from_slice(&record[5..5 + take]);
        filled += take;
        if take != payload_len {
            return Some((handshake_buf, PendingData::from_record(record, 5 + take)));
        }
    }

    Some((handshake_buf, PendingData::default()))
}
