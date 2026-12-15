use std::borrow::Cow;
use std::net::IpAddr;
use std::time::Duration;

use async_http_proxy::{http_connect_tokio, http_connect_tokio_with_basic_auth};
use tokio::net::{TcpStream, lookup_host};
use tokio_socks::TargetAddr;
use tokio_socks::tcp::Socks5Stream;

use super::config::{OutboundConfig, ProxyConfig, ProxyKind};

/// Why an outbound connect failed.
///
/// The distinction is load-bearing: a refusal or reset means the address
/// answered, while a timeout means nothing did — the signature of a
/// DPI-blocked address, which the routing ladder treats very differently from
/// an address that merely said no.  Carried as a flag rather than parsed back
/// out of the message, whose wording varies by platform and proxy kind.
#[derive(Debug, Clone)]
pub struct OutboundError {
    pub reason: String,
    pub timed_out: bool,
}

impl OutboundError {
    fn failed(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            timed_out: false,
        }
    }

    fn timed_out(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            timed_out: true,
        }
    }
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for OutboundError {}

pub struct OutboundConnector {
    config: OutboundConfig,
    mark: Option<u32>,
}

impl OutboundConnector {
    pub fn direct() -> Self {
        Self {
            mark: None,
            config: OutboundConfig {
                proxy: None,
                no_proxy: None,
            },
        }
    }

    pub fn from_config(
        outbound_proxy: Option<&str>,
        no_proxy: Option<&str>,
        use_env: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            mark: None,
            config: OutboundConfig::from_sources(outbound_proxy, no_proxy, use_env)?,
        })
    }

    pub(crate) fn with_firewall_mark(mut self, mark: Option<u32>) -> Result<Self, String> {
        if mark.is_some() && !cfg!(target_os = "linux") {
            return Err("--outbound-mark requires Linux".into());
        }
        self.mark = mark;
        Ok(self)
    }

    pub(crate) fn firewall_mark(&self) -> Option<u32> {
        self.mark
    }

    pub fn summary(&self) -> Option<String> {
        self.config.proxy.as_ref().map(ProxyConfig::summary)
    }

    pub(crate) fn connects_directly(&self, target_host: &str, target_port: u16) -> bool {
        self.config.proxy.is_none() || self.should_bypass(target_host, target_port)
    }

    pub async fn connect(
        &self,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, OutboundError> {
        if let Some(proxy) = &self.config.proxy
            && !self.should_bypass(target_host, target_port)
        {
            return match tokio::time::timeout(
                timeout,
                self.connect_via_proxy(proxy, target_host, target_port),
            )
            .await
            {
                Ok(result) => result.map_err(OutboundError::failed),
                Err(_) => Err(OutboundError::timed_out(format!(
                    "proxy {} handshake timed out",
                    proxy.summary()
                ))),
            };
        }
        match tokio::time::timeout(timeout, self.connect_tcp(target_host, target_port)).await {
            Ok(result) => result.map_err(OutboundError::failed),
            Err(_) => Err(OutboundError::timed_out("TCP connect timed out")),
        }
    }

    /// Community zones can change DNS without a software update. Filter
    /// resolved destinations before dialing, without a second DNS lookup.
    /// A configured upstream proxy is trusted to enforce its own DNS policy.
    pub(crate) async fn connect_public(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> std::io::Result<TcpStream> {
        if !self.connects_directly(host, port) {
            return self
                .connect(host, port, timeout)
                .await
                .map_err(std::io::Error::other);
        }
        tokio::time::timeout(timeout, async {
            let mut last = std::io::Error::other("no public destination");
            for addr in lookup_host((host, port))
                .await?
                .filter(|a| crate::relay::allowed_ip(a.ip()))
            {
                match self.connect_tcp(&addr.ip().to_string(), port).await {
                    Ok(tcp) => return Ok(tcp),
                    Err(e) => last = std::io::Error::other(e),
                }
            }
            Err(last)
        })
        .await?
    }

    fn should_bypass(&self, target_host: &str, target_port: u16) -> bool {
        self.config
            .no_proxy
            .as_ref()
            .is_some_and(|no_proxy| no_proxy.matches(target_host, target_port))
    }

    async fn connect_via_proxy(
        &self,
        proxy: &ProxyConfig,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, String> {
        match proxy.kind {
            ProxyKind::Http => self
                .connect_http_proxy(proxy, target_host, target_port)
                .await
                .map_err(|e| format!("HTTP proxy {}: {e}", proxy.summary())),
            ProxyKind::Socks5 { remote_dns } => self
                .connect_socks5_proxy(proxy, target_host, target_port, remote_dns)
                .await
                .map_err(|e| format!("SOCKS5 proxy {}: {e}", proxy.summary())),
        }
    }

    async fn connect_http_proxy(
        &self,
        proxy: &ProxyConfig,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, String> {
        let mut stream = self.connect_tcp(&proxy.host, proxy.port).await?;
        let target_host = if target_host.contains(':') && !target_host.starts_with('[') {
            Cow::Owned(format!("[{target_host}]"))
        } else {
            Cow::Borrowed(target_host)
        };

        if let Some(username) = proxy.username.as_deref() {
            http_connect_tokio_with_basic_auth(
                &mut stream,
                &target_host,
                target_port,
                username,
                proxy.password.as_deref().unwrap_or(""),
            )
            .await
        } else {
            http_connect_tokio(&mut stream, &target_host, target_port).await
        }
        .map_err(|e| e.to_string())?;

        Ok(stream)
    }

    async fn connect_socks5_proxy(
        &self,
        proxy: &ProxyConfig,
        target_host: &str,
        target_port: u16,
        remote_dns: bool,
    ) -> Result<TcpStream, String> {
        let target = socks5_target(target_host, target_port, remote_dns).await?;
        let socket = self.connect_tcp(&proxy.host, proxy.port).await?;

        let stream = if let Some(username) = proxy.username.as_deref() {
            Socks5Stream::connect_with_password_and_socket(
                socket,
                target,
                username,
                proxy.password.as_deref().unwrap_or(""),
            )
            .await
        } else {
            Socks5Stream::connect_with_socket(socket, target).await
        }
        .map_err(|e| e.to_string())?;

        Ok(stream.into_inner())
    }

    async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        #[cfg(target_os = "linux")]
        if let Some(mark) = self.mark {
            let addrs = lookup_host((host, port))
                .await
                .map_err(|e| format!("TCP lookup: {e}"))?;
            let mut last_error = None;
            for addr in addrs {
                let socket = if addr.is_ipv4() {
                    tokio::net::TcpSocket::new_v4()
                } else {
                    tokio::net::TcpSocket::new_v6()
                };
                let socket = match socket {
                    Ok(socket) => socket,
                    Err(error) => {
                        last_error = Some(error);
                        continue;
                    }
                };
                socket2::SockRef::from(&socket)
                    .set_mark(mark)
                    .map_err(|e| format!("SO_MARK {mark:#x}: {e}"))?;
                match socket.connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
            return Err(last_error.map_or_else(
                || "TCP lookup returned no addresses".to_owned(),
                |e| format!("TCP connect: {e}"),
            ));
        }
        TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("TCP connect: {e}"))
    }
}

async fn socks5_target<'a>(
    host: &'a str,
    port: u16,
    remote_dns: bool,
) -> Result<TargetAddr<'a>, String> {
    if remote_dns {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip((ip, port).into()));
        }
        return Ok(TargetAddr::Domain(Cow::Borrowed(host), port));
    }

    lookup_host((host, port))
        .await
        .map_err(|e| format!("SOCKS5 local DNS lookup: {e}"))?
        .next()
        .map(TargetAddr::Ip)
        .ok_or_else(|| "SOCKS5 local DNS lookup returned no addresses".to_string())
}
