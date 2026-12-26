use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_http_proxy::{http_connect_tokio, http_connect_tokio_with_basic_auth};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::net::{TcpSocket, TcpStream, lookup_host};
use tokio_socks::TargetAddr;
use tokio_socks::tcp::Socks5Stream;

/// Address family to try first when DNS returns both IPv4 and IPv6 records.
/// The other family remains a fallback unless IPv6 is explicitly disabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum IpPreference {
    #[default]
    Ipv4,
    Ipv6,
}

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
    ip_preference: IpPreference,
    ipv6_enabled: bool,
}

impl OutboundConnector {
    pub fn direct() -> Self {
        Self {
            mark: None,
            ip_preference: IpPreference::Ipv4,
            ipv6_enabled: true,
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
            ip_preference: IpPreference::Ipv4,
            ipv6_enabled: true,
            config: OutboundConfig::from_sources(outbound_proxy, no_proxy, use_env)?,
        })
    }

    pub(crate) fn with_ip_settings(
        mut self,
        ip_preference: IpPreference,
        ipv6_enabled: bool,
    ) -> Self {
        self.ip_preference = ip_preference;
        self.ipv6_enabled = ipv6_enabled;
        self
    }

    pub(crate) fn allows_ipv6(&self) -> bool {
        self.ipv6_enabled
    }

    fn interleave<T>(preferred: Vec<T>, fallback: Vec<T>) -> Vec<T> {
        let mut preferred = preferred.into_iter();
        let mut fallback = fallback.into_iter();
        let mut ordered = Vec::new();
        loop {
            let mut found = false;
            if let Some(addr) = preferred.next() {
                ordered.push(addr);
                found = true;
            }
            if let Some(addr) = fallback.next() {
                ordered.push(addr);
                found = true;
            }
            if !found {
                break;
            }
        }
        ordered
    }

    pub(crate) fn order_ip_addrs(
        &self,
        addrs: impl IntoIterator<Item = IpAddr>,
    ) -> Vec<IpAddr> {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for addr in addrs {
            match addr {
                IpAddr::V4(_) => ipv4.push(addr),
                IpAddr::V6(_) if self.ipv6_enabled => ipv6.push(addr),
                IpAddr::V6(_) => {}
            }
        }
        match self.ip_preference {
            IpPreference::Ipv4 => Self::interleave(ipv4, ipv6),
            IpPreference::Ipv6 => Self::interleave(ipv6, ipv4),
        }
    }

    fn order_socket_addrs(
        &self,
        addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> Vec<SocketAddr> {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for addr in addrs {
            if addr.is_ipv4() {
                ipv4.push(addr);
            } else if self.ipv6_enabled {
                ipv6.push(addr);
            }
        }
        match self.ip_preference {
            IpPreference::Ipv4 => Self::interleave(ipv4, ipv6),
            IpPreference::Ipv6 => Self::interleave(ipv6, ipv4),
        }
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
        // HTTP CONNECT normally lets the proxy resolve the destination. When
        // IPv6 is explicitly disabled, resolve it here and send an IPv4
        // literal instead, so the remote proxy cannot silently choose IPv6.
        let target_host = if self.ipv6_enabled {
            if target_host.contains(':') && !target_host.starts_with('[') {
                Cow::Owned(format!("[{target_host}]"))
            } else {
                Cow::Borrowed(target_host)
            }
        } else {
            Cow::Owned(
                self.resolve_first_ip(target_host, target_port, "HTTP CONNECT")
                    .await?
                    .to_string(),
            )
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
        let target = self
            .socks5_target(target_host, target_port, remote_dns)
            .await?;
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

    async fn resolve_first_ip(
        &self,
        host: &str,
        port: u16,
        context: &str,
    ) -> Result<IpAddr, String> {
        let resolved = lookup_host((host, port))
            .await
            .map_err(|e| format!("{context} DNS lookup: {e}"))?;
        self.order_socket_addrs(resolved)
            .into_iter()
            .next()
            .map(|addr| addr.ip())
            .ok_or_else(|| {
                if self.ipv6_enabled {
                    format!("{context} DNS lookup returned no addresses")
                } else {
                    format!("{context} DNS lookup returned no IPv4 addresses (IPv6 is disabled)")
                }
            })
    }

    async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let resolved = lookup_host((host, port))
            .await
            .map_err(|e| format!("TCP lookup: {e}"))?;
        let addrs = self.order_socket_addrs(resolved);
        if addrs.is_empty() {
            return Err(if self.ipv6_enabled {
                "TCP lookup returned no addresses".to_owned()
            } else {
                "TCP lookup returned no IPv4 addresses (IPv6 is disabled)".to_owned()
            });
        }

        // Happy Eyeballs: start with the preferred family, then stagger
        // subsequent candidates by 250 ms. A black-holed preferred-family
        // route must not consume the entire connect timeout before the other
        // family gets a chance. The outer timeout in `connect()` remains the
        // total budget for all candidates.
        #[cfg(target_os = "linux")]
        let mark = self.mark;
        let mut attempts = FuturesUnordered::new();
        for (index, addr) in addrs.into_iter().enumerate() {
            attempts.push(async move {
                if index > 0 {
                    tokio::time::sleep(Duration::from_millis(250 * index as u64)).await;
                }

                let socket = if addr.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                }
                .map_err(|error| format!("TCP socket for {addr}: {error}"))?;

                #[cfg(target_os = "linux")]
                if let Some(mark) = mark {
                    socket2::SockRef::from(&socket)
                        .set_mark(mark)
                        .map_err(|error| format!("SO_MARK {mark:#x}: {error}"))?;
                }

                socket
                    .connect(addr)
                    .await
                    .map_err(|error| format!("TCP connect to {addr}: {error}"))
            });
        }

        let mut last_error = None;
        while let Some(result) = attempts.next().await {
            match result {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or_else(|| {
            "TCP connection failed without an address-specific error".to_owned()
        }))
    }

    async fn socks5_target<'a>(
        &self,
        host: &'a str,
        port: u16,
        remote_dns: bool,
    ) -> Result<TargetAddr<'a>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if matches!(ip, IpAddr::V6(_)) && !self.ipv6_enabled {
                return Err("IPv6 destination rejected because IPv6 is disabled".into());
            }
            return Ok(TargetAddr::Ip((ip, port).into()));
        }

        // SOCKS5H deliberately delegates DNS to the remote proxy while IPv6
        // is allowed. A hard IPv6-off setting overrides remote DNS and sends
        // a locally selected IPv4 literal, preventing the remote proxy from
        // choosing an IPv6 destination behind the operator's back.
        if remote_dns && self.ipv6_enabled {
            return Ok(TargetAddr::Domain(Cow::Borrowed(host), port));
        }

        let ip = self.resolve_first_ip(host, port, "SOCKS5").await?;
        Ok(TargetAddr::Ip((ip, port).into()))
    }
}

#[cfg(test)]
mod ip_family_tests {
    use super::{IpPreference, OutboundConnector};
    use std::net::{IpAddr, SocketAddr};
    use tokio_socks::TargetAddr;

    fn connector(preference: IpPreference, ipv6_enabled: bool) -> OutboundConnector {
        OutboundConnector::direct().with_ip_settings(preference, ipv6_enabled)
    }

    fn addresses() -> Vec<SocketAddr> {
        vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ]
    }

    #[test]
    fn ipv4_preference_starts_ipv4_then_staggers_ipv6() {
        let ordered = connector(IpPreference::Ipv4, true).order_socket_addrs(addresses());
        assert!(ordered[0].is_ipv4());
        assert!(ordered[1].is_ipv6());
        assert!(ordered[2].is_ipv4());
        assert!(ordered[3].is_ipv6());
    }

    #[test]
    fn ipv6_preference_starts_ipv6_then_staggers_ipv4() {
        let ordered = connector(IpPreference::Ipv6, true).order_socket_addrs(addresses());
        assert!(ordered[0].is_ipv6());
        assert!(ordered[1].is_ipv4());
        assert!(ordered[2].is_ipv6());
        assert!(ordered[3].is_ipv4());
    }

    #[test]
    fn disabling_ipv6_removes_every_ipv6_candidate() {
        let ordered = connector(IpPreference::Ipv6, false).order_socket_addrs(addresses());
        assert_eq!(ordered.len(), 2);
        assert!(ordered.iter().all(|addr| addr.is_ipv4()));
        assert_eq!(
            connector(IpPreference::Ipv6, false)
                .order_ip_addrs([
                    IpAddr::V6("2001:db8::1".parse().unwrap()),
                    IpAddr::V4("192.0.2.1".parse().unwrap()),
                ]),
            vec![IpAddr::V4("192.0.2.1".parse().unwrap())]
        );
    }

    #[tokio::test]
    async fn socks5h_keeps_remote_dns_when_ipv6_is_allowed() {
        let connector = OutboundConnector::from_config(
            Some("socks5h://127.0.0.1:1080"),
            None,
            false,
        )
        .unwrap()
        .with_ip_settings(IpPreference::Ipv6, true);

        let target = connector
            .socks5_target("example.com", 443, true)
            .await
            .unwrap();
        assert!(matches!(target, TargetAddr::Domain(_, 443)));
    }

    #[tokio::test]
    async fn strict_ipv6_off_overrides_socks5h_remote_dns() {
        let connector = OutboundConnector::from_config(
            Some("socks5h://127.0.0.1:1080"),
            None,
            false,
        )
        .unwrap()
        .with_ip_settings(IpPreference::Ipv6, false);

        let target = connector
            .socks5_target("localhost", 443, true)
            .await
            .unwrap();
        match target {
            TargetAddr::Ip(addr) => assert!(addr.is_ipv4()),
            TargetAddr::Domain(_, _) => panic!("strict IPv6-off must not delegate DNS"),
        }
    }

    #[tokio::test]
    async fn strict_ipv6_off_rejects_an_explicit_ipv6_socks_target() {
        let connector = connector(IpPreference::Ipv4, false);
        let result = connector
            .socks5_target("2001:db8::1", 443, true)
            .await;
        assert!(result.is_err());
    }

}
