//! A local profile or the compiled-in copy anchors the offline key. A remote
//! update can rotate coordinator endpoints and the online signing key, never
//! its own trust anchor. Only the signed envelope is fetched or cached.
use super::*;
use crate::outbound::OutboundConnector;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio_rustls::TlsConnector;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u64,
    pub expires: u64,
    pub coordinator: Key,
    pub endpoints: Vec<SocketAddr>,
    pub certificate: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Bootstrap {
    pub root: Key,
    pub signed: Signed,
}
impl Bootstrap {
    pub fn encode(&self) -> io::Result<String> {
        Ok(format!("relay1:{}", hex::encode(serde_json::to_vec(self)?)))
    }
    pub fn decode(s: &str) -> io::Result<Self> {
        let s = s
            .trim()
            .strip_prefix("relay1:")
            .ok_or_else(|| bad("invalid relay profile"))?;
        require(s.len() <= MAX_BODY * 2, "oversized relay profile")?;
        Ok(serde_json::from_slice(
            &hex::decode(s).map_err(|_| bad("invalid profile encoding"))?,
        )?)
    }
    pub fn manifest(&self) -> io::Result<Manifest> {
        let m: Manifest = self.signed.verify("manifest", &self.root)?;
        require(
            m.version > 0
                && (1..=8).contains(&m.endpoints.len())
                && m.endpoints
                    .iter()
                    .all(|a| allowed_ip(a.ip()) && a.port() > 0),
            "invalid coordinator address",
        )?;
        m.tls()?;
        Ok(m)
    }
}
impl Manifest {
    fn tls(&self) -> io::Result<TlsConnector> {
        let mut roots = rustls::RootCertStore::empty();
        let der =
            hex::decode(&self.certificate).map_err(|_| bad("invalid coordinator certificate"))?;
        roots
            .add(CertificateDer::from(der))
            .map_err(io::Error::other)?;
        Ok(TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )))
    }
    async fn request(
        &self,
        addr: SocketAddr,
        out: &OutboundConnector,
        path: &str,
        data: Bytes,
    ) -> io::Result<Bytes> {
        let tcp = out
            .connect(&addr.ip().to_string(), addr.port(), Duration::from_secs(3))
            .await
            .map_err(io::Error::other)?;
        let tls = self
            .tls()?
            .connect(ServerName::from(addr.ip()), tcp)
            .await?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(io::Error::other)?;
        let _guard = crate::runtime::AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let req = http::Request::post(path)
            .header("host", addr.to_string())
            .header("content-type", "application/json")
            .body(Full::new(data))
            .map_err(io::Error::other)?;
        let res = send.send_request(req).await.map_err(io::Error::other)?;
        require(res.status() == 200, "directory request rejected")?;
        Ok(Limited::new(res.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| bad("invalid directory body"))?
            .to_bytes())
    }
}
pub(crate) struct Directory {
    anchor: Key,
    current: RwLock<Manifest>,
    embedded: bool,
    preferred: AtomicUsize,
}
impl Directory {
    pub fn load(config: &crate::config::Config) -> io::Result<Arc<Self>> {
        let text = match config.relay_bootstrap.as_deref() {
            Some(s) if s.starts_with("relay1:") => s.to_owned(),
            Some(path) => fs::read_to_string(path)?,
            None => include_str!("bootstrap.txt").trim().to_owned(),
        };
        require(
            !text.starts_with('#'),
            "no public relay network configured, supply --relay-bootstrap",
        )?;
        let b = Bootstrap::decode(&text)?;
        let dir = Arc::new(Self {
            anchor: b.root,
            current: RwLock::new(b.manifest()?),
            embedded: config.relay_bootstrap.is_none(),
            preferred: AtomicUsize::new(0),
        });
        if dir.embedded
            && let Ok(cached) = fs::read_to_string(dir.cache())
        {
            dir.update(&cached, false)?;
        }
        if !dir.embedded {
            dir.snapshot()?;
        }
        Ok(dir)
    }
    fn cache(&self) -> std::path::PathBuf {
        state_dir().join(format!("{}.manifest", hex::encode(self.anchor)))
    }
    pub fn snapshot(&self) -> io::Result<Manifest> {
        let m = self.current.read().unwrap();
        require(m.expires > now(), "relay manifest expired")?;
        Ok(m.clone())
    }
    fn update(&self, s: &str, persist: bool) -> io::Result<()> {
        let b = Bootstrap::decode(s)?;
        require(b.root == self.anchor, "untrusted manifest key")?;
        let m = b.manifest()?;
        let mut current = self.current.write().unwrap();
        if m.version <= current.version {
            return Ok(());
        }
        if persist {
            require(m.expires > now(), "expired manifest")?;
            fs::create_dir_all(state_dir())?;
            let tmp = self
                .cache()
                .with_extension(format!("tmp-{}", rand::random::<u64>()));
            private_write(&tmp, s.as_bytes())?;
            fs::rename(tmp, self.cache())?;
        }
        *current = m;
        self.preferred.store(0, Ordering::Relaxed);
        Ok(())
    }
    pub async fn refresh(&self, out: &OutboundConnector) {
        if !self.embedded {
            return;
        }
        loop {
            if let Ok(body) = crate::default_domains::http::https_get(
                "raw.githubusercontent.com",
                "/valnesfjord/tg-ws-proxy-rs/refs/heads/main/.github/relay-bootstrap.txt",
                out,
            )
            .await
                && self.update(&body, true).is_err()
            {
                tracing::warn!("rejected relay manifest update");
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }
    pub async fn post<T: DeserializeOwned>(
        &self,
        out: &OutboundConnector,
        path: &str,
        body: &impl Serialize,
    ) -> io::Result<T> {
        let m = self.snapshot()?;
        let data = Bytes::from(serde_json::to_vec(body)?);
        let mut error = bad("no available coordinator");
        let start = self.preferred.load(Ordering::Relaxed);
        for offset in 0..m.endpoints.len() {
            let index = (start + offset) % m.endpoints.len();
            let addr = m.endpoints[index];
            match tokio::time::timeout(
                Duration::from_secs(4),
                m.request(addr, out, path, data.clone()),
            )
            .await
            {
                Ok(Ok(reply)) => {
                    let parsed = serde_json::from_slice(&reply)?;
                    self.preferred.store(index, Ordering::Relaxed);
                    return Ok(parsed);
                }
                Ok(Err(e)) => error = e,
                Err(_) => error = io::ErrorKind::TimedOut.into(),
            }
            // A caller can cancel before we reach the last replica. Remember
            // progress without undoing a concurrent request's successful pick.
            let _ = self.preferred.compare_exchange(
                index,
                (index + 1) % m.endpoints.len(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        Err(error)
    }
}

#[cfg(test)]
mod tests;
