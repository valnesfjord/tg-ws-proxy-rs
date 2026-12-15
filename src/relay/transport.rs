//! FakeTLS only camouflages records. The signed directory supplies a separate
//! Noise responder key. The transcript binds the hello exchange, and no
//! authorisation or traffic is sent in replayable early data.
use super::*;
use crate::faketls::*;
use crate::runtime::AbortOnDrop;
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
};
use sha2::{Digest, Sha256};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) struct Channel {
    stream: Box<dyn Stream>,
    binding: Key,
    _task: Option<AbortOnDrop>,
}
impl AsyncRead for Channel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Channel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}
const EXPORTER: &[u8] = b"EXPORTER-Channel-Binding";
const CHUNK: usize = 4096;

#[derive(Debug)]
struct PinKey(Key);
impl ServerCertVerifier for PinKey {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !chain.is_empty() || Sha256::digest(end.as_ref())[..] != self.0 {
            return Err(rustls::Error::General("wrong relay key".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            sig,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub(super) struct Acceptor {
    tls: TlsAcceptor,
    noise: Vec<u8>,
    replays: Mutex<ReplayCache>,
}
fn noise<'a>() -> snow::Builder<'a> {
    snow::Builder::new("Noise_NK_25519_ChaChaPoly_SHA256".parse().unwrap())
}
impl Acceptor {
    pub fn new(node: &mut Node) -> io::Result<Self> {
        let signing = rustls::crypto::ring::sign::any_eddsa_type(&Identity::generate()?.into())
            .map_err(io::Error::other)?;
        let spki = signing
            .public_key()
            .ok_or_else(|| bad("missing SPKI"))?
            .as_ref()
            .to_vec();
        node.tls = Sha256::digest(&spki).into();
        let certified = rustls::sign::CertifiedKey::new(vec![CertificateDer::from(spki)], signing);
        let resolver = rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc::new(certified));
        let mut cfg =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver));
        cfg.send_tls13_tickets = 0;
        let keys = noise().generate_keypair().map_err(io::Error::other)?;
        node.noise.copy_from_slice(&keys.public);
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(cfg)),
            noise: keys.private,
            replays: Mutex::default(),
        })
    }
    pub async fn accept(&self, mut tcp: TcpStream, node: &Node) -> io::Result<(Channel, Mode)> {
        let record = read_tls_record_bytes(&mut tcp, TLS_MAX_RECORD_PAYLOAD)
            .await?
            .ok_or_else(|| bad("no hello"))?;
        if let Some((hello, at)) = parse_faketls_client_hello_signed(&record, &node.hello) {
            require(
                faketls_timestamp_fresh(at, now())
                    && hello
                        .hostname
                        .as_ref()
                        .is_some_and(|name| node.sni.contains(name))
                    && self
                        .replays
                        .lock()
                        .unwrap()
                        .first_seen(hello.random, Instant::now()),
                "unrecognised hello",
            )?;
            let reply = build_faketls_server_hello(&node.hello, &hello);
            tcp.write_all(&reply).await?;
            let hash = transcript(&record, &reply);
            let hs = noise()
                .local_private_key(&self.noise)
                .and_then(|b| b.prologue(&hash))
                .and_then(|b| b.build_responder())
                .map_err(io::Error::other)?;
            Ok((noise_stream(tcp, hs, false).await?, Mode::Faketls))
        } else {
            // Replay the already consumed first record to rustls, including
            // fragmented hellos. No application bytes are consumed here.
            let mut initial = Ok(());
            let handshake = self.tls.accept_with(tcp, |session| {
                initial = (|| {
                    let mut data = record.as_slice();
                    while !data.is_empty() {
                        require(session.read_tls(&mut data)? > 0, "incomplete hello")?;
                        session.process_new_packets().map_err(io::Error::other)?;
                    }
                    Ok::<_, io::Error>(())
                })();
            });
            initial?;
            let tls = handshake.await?;
            let binding = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], EXPORTER, Some(&[]))
                .map_err(io::Error::other)?;
            Ok((
                Channel {
                    stream: Box::new(tls),
                    binding,
                    _task: None,
                },
                Mode::Tls,
            ))
        }
    }
}

fn transcript(hello: &[u8], reply: &[u8]) -> Key {
    Sha256::new()
        .chain_update(b"tg-ws-relay/v1/faketls")
        .chain_update(hello)
        .chain_update(reply)
        .finalize()
        .into()
}
async fn fake(mut tcp: TcpStream, node: &Node) -> io::Result<Channel> {
    let sni = &node.sni[rand::random_range(0..node.sni.len())];
    let mut hello = build_faketls_client_hello(sni);
    sign_faketls_client_hello(&mut hello, &node.hello);
    tcp.write_all(&hello).await?;
    let mut reply = Vec::new();
    for kind in [
        TLS_RECORD_HANDSHAKE,
        TLS_RECORD_CHANGE_CIPHER_SPEC,
        TLS_RECORD_APPLICATION_DATA,
    ] {
        let record = read_tls_record_bytes(&mut tcp, 8192)
            .await?
            .ok_or_else(|| bad("missing fake handshake"))?;
        require(
            record[0] == kind && record[1..3] == TLS_VERSION_12,
            "bad fake handshake",
        )?;
        reply.extend(record);
    }
    let h = transcript(&hello, &reply);
    let hs = noise()
        .remote_public_key(&node.noise)
        .and_then(|b| b.prologue(&h))
        .and_then(|b| b.build_initiator())
        .map_err(io::Error::other)?;
    tcp.write_all(&[20, 3, 3, 0, 1, 1]).await?;
    noise_stream(tcp, hs, true).await
}
async fn noise_stream(
    mut tcp: TcpStream,
    mut hs: snow::HandshakeState,
    initiator: bool,
) -> io::Result<Channel> {
    let mut buf = vec![0; 128];
    for sending in [initiator, !initiator] {
        if sending {
            let n = hs
                .write_message(&[], &mut buf)
                .map_err(|_| bad("Noise write"))?;
            write_tls_appdata(&mut tcp, &buf[..n]).await?;
        } else {
            let n = read_tls_appdata(&mut tcp, &mut buf).await?;
            require(n == 48, "bad Noise handshake")?;
            hs.read_message(&buf[..n], &mut [])
                .map_err(|_| bad("Noise authentication failed"))?;
        }
    }
    let binding = hs.get_handshake_hash().try_into().unwrap();
    let state = Mutex::new(hs.into_transport_mode().map_err(io::Error::other)?);
    let (stream, pipe) = tokio::io::duplex(CHUNK);
    let pump = tokio::spawn(async move {
        let (mut wire_in, mut wire_out) = tcp.into_split();
        let (mut plain_in, mut plain_out) = tokio::io::split(pipe);
        let send = async {
            let mut plain = vec![0; CHUNK];
            let mut cipher = vec![0; CHUNK + 16];
            loop {
                let n = plain_in.read(&mut plain).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(());
                }
                let len = state
                    .lock()
                    .unwrap()
                    .write_message(&plain[..n], &mut cipher)
                    .map_err(io::Error::other)?;
                write_tls_appdata(&mut wire_out, &cipher[..len]).await?;
            }
        };
        let recv = async {
            let mut plain = vec![0; CHUNK];
            let mut cipher = vec![0; CHUNK + 16];
            loop {
                let n = read_tls_appdata(&mut wire_in, &mut cipher).await?;
                if n <= 16 {
                    return Ok::<_, io::Error>(());
                }
                let len = state
                    .lock()
                    .unwrap()
                    .read_message(&cipher[..n], &mut plain)
                    .map_err(io::Error::other)?;
                plain_out.write_all(&plain[..len]).await?;
            }
        };
        tokio::select! { _ = send => {}, _ = recv => {} }
    });
    Ok(Channel {
        stream: Box::new(stream),
        binding,
        _task: Some(AbortOnDrop(pump)),
    })
}

pub(super) async fn connect(
    tcp: TcpStream,
    grant: &Grant,
    ticket: &Signed,
    mode: Mode,
    key: &Identity,
) -> io::Result<Channel> {
    let mut channel = match mode {
        Mode::Tls => {
            let cfg =
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(PinKey(grant.node.tls)))
                    .with_no_client_auth();
            let tls = TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::from(grant.ip), tcp)
                .await?;
            let binding = tls
                .get_ref()
                .1
                .export_keying_material([0; 32], EXPORTER, Some(&[]))
                .map_err(io::Error::other)?;
            Channel {
                stream: Box::new(tls),
                binding,
                _task: None,
            }
        }
        Mode::Faketls => fake(tcp, &grant.node).await?,
    };
    let proof = key.sign("open", &(channel.binding, &ticket.signature, mode))?;
    let access = serde_json::to_vec(&Access {
        ticket: ticket.clone(),
        proof,
    })?;
    require(access.len() <= 8192, "grant too large")?;
    channel.write_u16(access.len() as u16).await?;
    channel.write_all(&access).await?;
    channel.flush().await?;
    require(channel.read_u8().await? == 1, "relay declined tunnel")?;
    Ok(channel)
}
pub(super) async fn authenticate(
    channel: &mut Channel,
    mode: Mode,
    node: &Node,
    coordinator: &Key,
) -> io::Result<(i16, Exit)> {
    let len = channel.read_u16().await? as usize;
    require((1..=8192).contains(&len), "invalid request length")?;
    let mut bytes = vec![0; len];
    channel.read_exact(&mut bytes).await?;
    let Access { proof, ticket } = serde_json::from_slice(&bytes)?;
    let grant: Grant = ticket.verify("grant", coordinator)?;
    grant.validate()?;
    require(
        &grant.node == node && grant.modes.contains(&mode),
        "wrong target",
    )?;
    let actual: (Key, String, Mode) = proof.verify("open", &grant.client)?;
    require(
        actual == (channel.binding, ticket.signature, mode),
        "wrong channel",
    )?;
    Ok((grant.dc, grant.exit))
}
