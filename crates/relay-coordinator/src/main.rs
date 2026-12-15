//! Single logical directory with an offline manifest signer and an online
//! short-lived grant signer. The HTTP peer is the only source of addresses.
//! There is no forwarding endpoint and no API to enumerate registrations.
mod registry;

use clap::{Parser, Subcommand};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use registry::{Limits, Registry};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{fs, io};
use tg_ws_proxy_rs::{outbound::OutboundConnector, relay::*};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
struct Cli {
    #[arg(
        long,
        env = "TG_COORDINATOR_DIR",
        default_value = "relay-directory",
        global = true
    )]
    dir: PathBuf,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Create a new network. Move offline.pk8 out of the serving directory.
    Init {
        #[arg(
            long,
            env = "TG_COORDINATOR_ENDPOINT",
            value_delimiter = ',',
            required = true
        )]
        endpoint: Vec<SocketAddr>,
    },
    /// Extend the manifest lifetime with the offline key.
    Renew {
        #[arg(long, env = "TG_COORDINATOR_OFFLINE_KEY")]
        key: PathBuf,
    },
    /// Serve HTTPS on a dedicated address. Do not put an HTTP proxy in front.
    Serve {
        #[arg(long, env = "TG_COORDINATOR_LISTEN")]
        listen: SocketAddr,
    },
}
fn profile(dir: &Path) -> io::Result<Bootstrap> {
    Bootstrap::decode(&fs::read_to_string(dir.join("bootstrap.txt"))?)
}
fn publish(dir: &Path, offline: &Identity, manifest: Manifest) -> io::Result<()> {
    let b = Bootstrap {
        root: offline.public(),
        signed: offline.sign("manifest", &manifest)?,
    };
    b.manifest()?;
    let tmp = dir.join("bootstrap.new");
    private_write(&tmp, b.encode()?.as_bytes())?;
    fs::rename(tmp, dir.join("bootstrap.txt"))?;
    println!(
        "Public profile written to {}",
        dir.join("bootstrap.txt").display()
    );
    Ok(())
}
fn init(dir: &Path, endpoints: Vec<SocketAddr>) -> io::Result<()> {
    require(
        (1..=8).contains(&endpoints.len())
            && endpoints.iter().all(|a| allowed_ip(a.ip()) && a.port() > 0),
        "expected 1–8 public IP:port endpoints",
    )?;
    fs::create_dir_all(dir)?;
    let cert = rcgen::generate_simple_self_signed(
        endpoints
            .iter()
            .map(|a| a.ip().to_string())
            .collect::<Vec<_>>(),
    )
    .map_err(io::Error::other)?;
    let der = cert.serialize_der().map_err(io::Error::other)?;
    private_write(&dir.join("tls.pk8"), &cert.serialize_private_key_der())?;
    let offline = Identity::load_or_create(&dir.join("offline.pk8"))?;
    let online = Identity::load_or_create(&dir.join("authority.pk8"))?;
    publish(
        dir,
        &offline,
        Manifest {
            version: 1,
            expires: now() + 90 * 86400,
            coordinator: online.public(),
            endpoints,
            certificate: hex::encode(der),
        },
    )?;
    println!("Keep offline.pk8 offline. Distribute only bootstrap.txt.");
    Ok(())
}

struct State {
    authority: Identity,
    expires: u64,
    registry: Mutex<Registry>,
}
impl State {
    async fn request(&self, peer: IpAddr, req: Request<Incoming>) -> io::Result<Bytes> {
        require(
            self.expires > now() && req.method() == hyper::Method::POST,
            "invalid request",
        )?;
        let (head, body) = req.into_parts();
        let data = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|_| io::Error::other("invalid body"))?
            .to_bytes();
        match head.uri.path() {
            "/v1/heartbeat" => {
                let signed: Signed = serde_json::from_slice(&data)?;
                let announced: Announce = serde_json::from_str(&signed.payload)?;
                let verified: Announce = signed.verify("heartbeat", &announced.node.id)?;
                require(
                    verified.network == self.authority.public(),
                    "foreign network",
                )?;
                self.registry
                    .lock()
                    .unwrap()
                    .register(peer, verified, now())?;
                Ok(Bytes::from_static(b"true"))
            }
            "/v1/lookup" => {
                let req: Lookup = serde_json::from_slice(&data)?;
                let grants = self.registry.lock().unwrap().lookup(peer, &req, now())?;
                let signed = grants
                    .iter()
                    .map(|g| self.authority.sign("grant", g))
                    .collect::<io::Result<Vec<_>>>()?;
                Ok(serde_json::to_vec(&signed)?.into())
            }
            _ => Err(io::Error::other("unknown path")),
        }
    }
}

async fn monitor(state: Arc<State>, mut db: rusqlite::Connection) {
    let mut tasks = tokio::task::JoinSet::new();
    let mut saved = now();
    loop {
        while tasks.try_join_next().is_some() {}
        let time = now();
        if time >= state.expires {
            break;
        }
        let jobs = state
            .registry
            .lock()
            .unwrap()
            .schedule(time, 16usize.saturating_sub(tasks.len()));
        for job in jobs {
            let state = state.clone();
            tasks.spawn(async move {
                if job.verify {
                    let ok = verify_endpoint(
                        &OutboundConnector::direct(),
                        &state.authority,
                        &job.node,
                        job.ip,
                    )
                    .await
                    .is_ok();
                    state
                        .registry
                        .lock()
                        .unwrap()
                        .complete(job, ok.then_some(0), now());
                    return;
                }
                let r = &job.route;
                let result = probe(
                    &OutboundConnector::direct(),
                    &state.authority,
                    job.node.clone(),
                    r.exit.clone(),
                    job.ip,
                    r.dc,
                    r.mode,
                )
                .await;
                let ms = result.as_ref().ok().map(|d| d.as_millis() as u64);
                #[cfg(debug_assertions)]
                eprintln!("probe DC{} {:?} {:?} {:?}", r.dc, r.mode, r.exit, result);
                state.registry.lock().unwrap().complete(job, ms, now());
            });
        }
        if time >= saved + 30 {
            saved = time;
            let rows = state.registry.lock().unwrap().snapshot();
            db = tokio::task::spawn_blocking(move || {
                if let Err(e) = registry::persist(&mut db, rows) {
                    eprintln!("Cannot persist ratings: {e}");
                }
                db
            })
            .await
            .expect("rating writer");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn serve(dir: &Path, listen: SocketAddr) -> io::Result<()> {
    let manifest = profile(dir)?.manifest()?;
    let authority = Identity::from_bytes(&fs::read(dir.join("authority.pk8"))?)?;
    require(
        manifest.expires > now() && authority.public() == manifest.coordinator,
        "expired manifest or wrong authority",
    )?;
    let cert = CertificateDer::from(hex::decode(manifest.certificate).map_err(io::Error::other)?);
    let key = PrivatePkcs8KeyDer::from(fs::read(dir.join("tls.pk8"))?);
    let config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .map_err(io::Error::other)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let db = rusqlite::Connection::open(dir.join("ratings.sqlite")).map_err(io::Error::other)?;
    let registry = Registry::new(registry::restore(&db).map_err(io::Error::other)?);
    let state = Arc::new(State {
        authority,
        expires: manifest.expires,
        registry: Mutex::new(registry),
    });
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let slots = Arc::new(Semaphore::new(128));
    let mut limits = Limits::default();
    tokio::spawn(monitor(state.clone(), db));
    println!("Listening for relay registrations and lookups on {listen}");
    loop {
        let (stream, addr) = listener.accept().await?;
        let ip = addr.ip().to_canonical();
        if !allowed_ip(ip) || !limits.admit(ip, now()) {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(5), async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let handler = service_fn(move |req| {
                    let state = state.clone();
                    async move {
                        let (status, body) = match state.request(ip, req).await {
                            Ok(data) => (200, data),
                            Err(_) => (400, Bytes::new()),
                        };
                        Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(body))
                    }
                });
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .max_headers(16)
                    .max_buf_size(16384)
                    .serve_connection(TokioIo::new(tls), handler)
                    .await;
            })
            .await;
        });
    }
}
#[tokio::main]
async fn main() -> io::Result<()> {
    tg_ws_proxy_rs::server::install_crypto_provider();
    let Cli { dir, command } = Cli::parse();
    match command {
        Action::Init { endpoint } => init(&dir, endpoint),
        Action::Renew { key } => {
            let b = profile(&dir)?;
            let offline = Identity::from_bytes(&fs::read(key)?)?;
            require(offline.public() == b.root, "not the network signing key")?;
            let mut manifest = b.manifest()?;
            manifest.version += 1;
            manifest.expires = now() + 90 * 86400;
            publish(&dir, &offline, manifest)
        }
        Action::Serve { listen } => serve(&dir, listen).await,
    }
}
