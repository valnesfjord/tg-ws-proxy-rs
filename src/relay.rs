//! A volunteer terminates the outer encrypted stream, never the WebSocket TLS
//! session inside it. Only a signed DC number crosses the routing boundary.
//! Coordinator messages are JSON, signed over the exact payload bytes with a
//! different context for each message type. Keys are never MTProxy secrets.

mod client;
mod directory;
mod transport;
mod volunteer;

pub(crate) use client::{Client, Observation, Opened, check};
pub use client::{probe, verify_endpoint};
pub(crate) use directory::Directory;
pub use directory::{Bootstrap, Manifest};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io};
pub(crate) use volunteer::{Listener, Tunnel, Volunteer};

pub const GRANT_TTL: u64 = 900;
pub const HEARTBEAT: u64 = 30;
pub const DCS: [i16; 12] = [2, -2, 4, -4, 1, -1, 3, -3, 5, -5, 203, -203];
pub const DEFAULT_SNI: &[&str] = &["www.yandex.ru", "sprinthost.ru"];
pub const MAX_BODY: usize = 32768;
pub type Key = [u8; 32];
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn bad(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.to_owned())
}
pub fn require(ok: bool, reason: &str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(bad(reason)) }
}

pub fn state_dir() -> std::path::PathBuf {
    std::env::var_os("TG_RELAY_STATE_DIR")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(std::path::PathBuf::from)
                .unwrap_or_default()
                .join(".tg-ws-relay")
        })
}

pub fn private_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use io::Write;
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

pub struct Identity(Ed25519KeyPair);
impl Identity {
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        Ed25519KeyPair::from_pkcs8(bytes)
            .map(Self)
            .map_err(|_| bad("invalid Ed25519 key"))
    }
    pub fn generate() -> io::Result<Vec<u8>> {
        Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .map(|doc| doc.as_ref().to_vec())
            .map_err(|_| bad("OS random source failed"))
    }
    pub fn ephemeral() -> io::Result<Self> {
        Self::from_bytes(&Self::generate()?)
    }
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        if !path.try_exists()? {
            private_write(path, &Self::generate()?)?;
        }
        Self::from_bytes(&fs::read(path)?)
    }
    pub fn public(&self) -> Key {
        self.0.public_key().as_ref().try_into().unwrap()
    }
    pub fn sign<T: Serialize>(&self, context: &str, msg: &T) -> io::Result<Signed> {
        let payload = serde_json::to_string(msg)?;
        let signature = hex::encode(self.0.sign(&signed_bytes(context, &payload)).as_ref());
        Ok(Signed { payload, signature })
    }
}
fn signed_bytes(context: &str, payload: &str) -> Vec<u8> {
    format!("tg-ws-relay/v1/{context}\0{payload}").into_bytes()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub payload: String,
    pub signature: String,
}
impl Signed {
    pub fn verify<T: DeserializeOwned>(&self, context: &str, key: &Key) -> io::Result<T> {
        let signature = hex::decode(&self.signature).map_err(|_| bad("bad signature encoding"))?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&signed_bytes(context, &self.payload), &signature)
            .map_err(|_| bad("signature rejected"))?;
        Ok(serde_json::from_str(&self.payload)?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Tls,
    Faketls,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum, Default)]
pub enum Transport {
    #[default]
    Auto,
    Tls,
    Faketls,
}
impl Transport {
    pub fn modes(self) -> &'static [Mode] {
        match self {
            Self::Auto => &[Mode::Tls, Mode::Faketls],
            Self::Tls => &[Mode::Tls],
            Self::Faketls => &[Mode::Faketls],
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum Egress {
    Direct,
    Cfworker,
    DefaultDomains,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Exit {
    Direct,
    Worker,
    Community(String),
}
impl Exit {
    pub fn domain(&self, dc: i16) -> String {
        let id = u32::from(dc.unsigned_abs());
        match self {
            Self::Community(zone) => crate::ws_client::cf_record(id, zone),
            _ => crate::ws_client::ws_domains(id, dc < 0).remove(0),
        }
    }
    pub fn permitted(&self, community: bool) -> bool {
        match self {
            Self::Community(zone) => {
                community && crate::default_domains::fallback_domains().contains(zone)
            }
            _ => true,
        }
    }
}
#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: Key,
    pub port: u16,
    pub tls: Key,
    pub noise: Key,
    pub hello: Key,
    pub sni: Vec<String>,
    pub exits: Vec<Exit>,
}
pub fn valid_sni(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && !domain.ends_with('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && domain.parse::<IpAddr>().is_err()
}
impl Node {
    pub fn valid(&self) -> bool {
        self.port != 0
            && (1..=16).contains(&self.exits.len())
            && self
                .exits
                .iter()
                .enumerate()
                .all(|(i, e)| e.permitted(true) && !self.exits[..i].contains(e))
            && (1..=8).contains(&self.sni.len())
            && self.sni.iter().all(|s| valid_sni(s))
    }
}
pub fn allowed_ip(ip: IpAddr) -> bool {
    #[cfg(all(feature = "relay-lab", debug_assertions))]
    if let IpAddr::V4(v) = ip
        && matches!(v.octets(), [172, 30, 99, _] | [127, 0, 0, _])
    {
        return true;
    }
    match ip {
        IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    v.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [198, 18 | 19, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [168, 63, 129, 16]
                )
        }
        IpAddr::V6(v) => {
            matches!(v.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Announce {
    pub node: Node,
    pub free: u16,
    pub time: u64,
    pub network: Key,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub community: bool,
    pub client: Key,
    pub dc: i16,
    pub modes: Vec<Mode>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub node: Node,
    pub exit: Exit,
    pub ip: IpAddr,
    pub client: Key,
    pub dc: i16,
    pub modes: Vec<Mode>,
    pub expires: u64,
}
impl Grant {
    fn address(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.node.port)
    }
    pub fn validate(&self) -> io::Result<()> {
        let t = now();
        require(
            self.node.valid()
                && self.node.exits.contains(&self.exit)
                && allowed_ip(self.ip)
                && DCS.contains(&self.dc)
                && self.expires > t
                && self.expires <= t + GRANT_TTL + 30
                && (1..=2).contains(&self.modes.len()),
            "invalid or expired relay grant",
        )
    }
}
#[derive(Serialize, Deserialize)]
struct Access {
    ticket: Signed,
    proof: Signed,
}

#[cfg(test)]
mod tests;
