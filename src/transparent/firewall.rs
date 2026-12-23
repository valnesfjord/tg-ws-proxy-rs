//! Mark only packets for which the kernel found a transparent socket. After
//! an unclean exit the rules can still be present, but new packets then
//! continue through the router until the next start removes our old objects.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::num::ParseIntError;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::warn;

use crate::config::{Config, DEFAULT_TRANSPARENT_MARK};
use crate::inbound::socks::{TELEGRAM_RANGES, is_telegram};

const STATE_DIR: &str = "/var/run/tg-ws-proxy-rs";
const NFT_TABLE: &str = "tg_ws_proxy_rs";
const LEGACY_MARK: u32 = 0x20000000;
const ROUTE_TABLE: &str = "10443";
// Packets already accepted by TPROXY must reach their socket before a broad
// policy lookup (such as Tailscale's table 52) can route them onward.
const RULE_PRIORITY: &str = "727";
const LEGACY_RULE_PRIORITY: &str = "10443";
const ROUTE_PROTOCOL: &str = "242";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn validate(config: &Config) -> Result<(), String> {
    if config.transparent
        && (config.socks_enabled || config.listen_faketls_domain.is_some() || config.check_listener)
    {
        return Err("--transparent is a standalone listener (use --check to probe routes)".into());
    }
    if let Some(port) = config.transparent_port
        && (config.port == port || (config.socks_enabled && config.socks_port == port))
    {
        return Err("--transparent-port must differ from other listener ports".into());
    }
    if config.interception_port() == Some(0) {
        return Err("--transparent requires a nonzero --port".into());
    }
    let mark = config.transparent_mark;
    if !mark.is_power_of_two() {
        return Err("--transparent-mark requires exactly one bit set".into());
    }
    if config
        .transparent_allow_mark
        .iter()
        .any(|value| value & mark != 0)
    {
        return Err(format!(
            "--transparent-allow-mark must leave the transparent bit {mark:#010x} clear"
        ));
    }
    if config.outbound_mark == Some(mark) {
        return Err(format!(
            "--outbound-mark equals the transparent mark {mark:#010x}"
        ));
    }
    if config.transparent_interface.is_empty()
        || config.transparent_interface.iter().any(|name| {
            name.is_empty()
                || name.len() >= libc::IFNAMSIZ
                || matches!(name.as_str(), "lo" | "." | "..")
                || !name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':')
                })
        })
    {
        return Err(
            "--transparent-interface requires LAN device names of at most 15 characters".into(),
        );
    }
    Ok(())
}

pub(crate) struct Firewall {
    _lock: File,
    owner: String,
    v6: bool,
    mark: u32,
    namespace: u64,
    start_ticks: u64,
    claimed: bool,
    journal_path: PathBuf,
    status_path: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Routing {
    Legacy,
    Scoped(u32),
}

impl Firewall {
    pub(crate) async fn install(config: &Config, v6: bool) -> io::Result<Self> {
        let state = Path::new(STATE_DIR);
        match fs::DirBuilder::new().mode(0o700).create(state) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(state)?;
        // The journal authorizes removal of persistent kernel objects.
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::Error::other(format!(
                "{STATE_DIR} must be a private directory owned by the proxy user"
            )));
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(state.join("transparent.lock"))?;
        lock.try_lock()
            .map_err(|error| io::Error::other(format!("transparent state is locked: {error}")))?;
        let namespace = fs::metadata("/proc/self/ns/net")?.ino();
        let journal_path = state.join("transparent-owner.json");
        let status_path = state.join("transparent.json");
        match fs::read(&journal_path) {
            Ok(data) => {
                let saved: Value = serde_json::from_slice(&data)?;
                let owner = saved["owner"].as_str().filter(|owner| {
                    owner.len() == 16 && owner.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
                let v6 = saved["ipv6"].as_bool();
                let (Some(owner), Some(v6), Some(saved_namespace)) =
                    (owner, v6, saved["namespace"].as_u64())
                else {
                    return Err(io::Error::other("invalid transparent firewall journal"));
                };
                if saved_namespace != namespace {
                    return Err(io::Error::other(
                        "transparent journal belongs to another network namespace",
                    ));
                }
                let claimed = saved["claimed"].as_bool().unwrap_or(false);
                let routing = if saved["scoped"].as_bool() == Some(true) {
                    let mark = match saved.get("mark") {
                        None => DEFAULT_TRANSPARENT_MARK,
                        Some(value) => value
                            .as_u64()
                            .and_then(|value| u32::try_from(value).ok())
                            .filter(|mark| mark.is_power_of_two())
                            .ok_or_else(|| {
                                io::Error::other("invalid mark in transparent firewall journal")
                            })?,
                    };
                    Routing::Scoped(mark)
                } else {
                    Routing::Legacy
                };
                remove_objects(owner, v6, claimed, routing).await?;
                fs::remove_file(&journal_path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        remove_file(&status_path)?;

        let owner = format!("{:016x}", rand::random::<u64>());
        let claim = table_claim(&owner);
        let interfaces: BTreeSet<_> = config
            .transparent_interface
            .iter()
            .map(String::as_str)
            .collect();
        let destinations = telegram_destinations(config);
        let mark = config.transparent_mark;
        let rules = ruleset(
            config.interception_port().expect("interception enabled"),
            mark,
            &config.transparent_allow_mark,
            &interfaces,
            &destinations,
            v6,
        );
        check_available(v6, mark).await?;
        let batch = format!("{claim}\n{rules}");
        command("nft", &["--check", "-f", "-"], Some(batch.as_bytes())).await?;
        let stat = fs::read_to_string("/proc/self/stat")?;
        let start_ticks = stat
            .rsplit_once(") ")
            .and_then(|(_, fields)| fields.split_whitespace().nth(19))
            .and_then(|ticks| ticks.parse().ok())
            .ok_or_else(|| io::Error::other("missing process start time in /proc/self/stat"))?;
        let mut firewall = Self {
            _lock: lock,
            owner,
            v6,
            mark,
            namespace,
            start_ticks,
            claimed: false,
            journal_path,
            status_path,
        };
        firewall.write_journal()?;
        if let Err(error) = firewall
            .apply(&claim, &rules, &interfaces, &destinations)
            .await
        {
            if let Err(cleanup) = firewall.remove().await {
                warn!(%cleanup, "could not roll back transparent rules; keeping the ownership journal");
            }
            return Err(error);
        }
        Ok(firewall)
    }

    fn write_journal(&self) -> io::Result<()> {
        write_status(
            &self.journal_path,
            &json!({
                "owner": self.owner, "ipv6": self.v6, "namespace": self.namespace,
                "start_ticks": self.start_ticks, "claimed": self.claimed, "scoped": true,
                "mark": self.mark,
            }),
        )
    }

    async fn apply(
        &mut self,
        claim: &str,
        rules: &str,
        interfaces: &BTreeSet<&str>,
        destinations: &[(IpAddr, u8)],
    ) -> io::Result<()> {
        // State directories can differ between mounts that share a network
        // namespace. Only the owner of the nft table may add policy routes.
        command("nft", &[claim], None).await?;
        self.claimed = true;
        self.write_journal()?;
        for family in families(self.v6) {
            let mut batch = String::new();
            for &(addr, prefix) in destinations {
                if addr.is_ipv4() == (family == "-4") {
                    append_route(&mut batch, "add", &format!("{addr}/{prefix}"));
                }
            }
            for interface in interfaces {
                append_rule(&mut batch, "add", Some((interface, self.mark)));
            }
            ip_command(&[family, "-batch", "-"], Some(batch.as_bytes())).await?;
        }
        command("nft", &["-f", "-"], Some(rules.as_bytes())).await?;
        write_status(
            &self.status_path,
            &json!({"pid": std::process::id(), "routes": []}),
        )
    }

    pub(crate) fn status_path(&self) -> PathBuf {
        self.status_path.clone()
    }

    pub(crate) async fn remove(&self) -> io::Result<()> {
        let status = remove_file(&self.status_path);
        remove_objects(
            &self.owner,
            self.v6,
            self.claimed,
            Routing::Scoped(self.mark),
        )
        .await?;
        remove_file(&self.journal_path)?;
        status
    }
}

fn families(ipv6: bool) -> impl Iterator<Item = &'static str> {
    ["-4", "-6"].into_iter().take(if ipv6 { 2 } else { 1 })
}

fn table_claim(owner: &str) -> String {
    format!("create table inet {NFT_TABLE} {{ comment \"tg-ws-proxy-rs {owner}\"; }}")
}

fn telegram_destinations(config: &Config) -> Vec<(IpAddr, u8)> {
    let exact = super::mapped_destinations(config)
        .map(|(_, ip)| ip)
        .filter(|&ip| !is_telegram(ip))
        .collect::<BTreeSet<_>>();
    TELEGRAM_RANGES
        .iter()
        .copied()
        .chain(
            exact
                .into_iter()
                .map(|addr| (addr, if addr.is_ipv4() { 32 } else { 128 })),
        )
        .collect()
}

fn ruleset(
    port: u16,
    mark: u32,
    allowed_marks: &[u32],
    interfaces: &BTreeSet<&str>,
    destinations: &[(IpAddr, u8)],
    ipv6: bool,
) -> String {
    let interfaces = interfaces
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut table =
        format!("add set inet {NFT_TABLE} lan {{ type ifname; elements = {{ {interfaces} }}; }}\n");
    for (version, family) in [(4, "ip"), (6, "ip6")]
        .into_iter()
        .take(if ipv6 { 2 } else { 1 })
    {
        let networks = destinations
            .iter()
            .filter(|(addr, _)| addr.is_ipv4() == (version == 4))
            .map(|(addr, prefix)| format!("{addr}/{prefix}"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(table, "add set inet {NFT_TABLE} {family}_telegram {{ type ipv{version}_addr; flags interval; elements = {{ {networks} }}; }}").unwrap();
    }
    writeln!(table, "add chain inet {NFT_TABLE} prerouting {{ type filter hook prerouting priority -90; policy accept; }}").unwrap();
    let rule = format!("add rule inet {NFT_TABLE} prerouting");
    // A WAN selector such as mwan3 can mark every LAN packet before this hook.
    // Match whole packet marks so an extra policy bit still bypasses interception.
    let mut allowed = BTreeSet::from([0]);
    allowed.extend(allowed_marks);
    let mark_guard = if allowed.len() == 1 {
        "meta mark != 0 return".to_owned()
    } else {
        let values = allowed
            .iter()
            .map(|m| format!("{m:#x}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("meta mark != {{ {values} }} return")
    };
    for expression in [
        "iifname != @lan return",
        "meta l4proto != tcp return",
        "tcp dport { 53, 853 } return",
        &mark_guard,
        "ct status dnat return",
        "fib daddr type local return",
    ] {
        writeln!(table, "{rule} {expression}").unwrap();
    }
    for (family, local) in [("ip", "0.0.0.0"), ("ip6", "[::]")]
        .into_iter()
        .take(if ipv6 { 2 } else { 1 })
    {
        // Remember the flows we actually intercepted so turning the service
        // on does not redirect the middle of an existing forwarded stream.
        let redirect = format!("tproxy {family} to {local}:{port}");
        writeln!(table, "{rule} {family} daddr @{family}_telegram meta l4proto tcp ct mark & {mark:#x} != 0 {redirect} meta mark set {mark:#x} accept").unwrap();
        writeln!(table, "{rule} {family} daddr @{family}_telegram ct state new tcp flags & (syn | ack) == syn {redirect} ct mark set ct mark | {mark:#x} meta mark set {mark:#x} accept").unwrap();
    }
    table
}

async fn check_available(ipv6: bool, mark: u32) -> io::Result<()> {
    if nft_has_table().await? {
        return Err(io::Error::other(format!(
            "nft table inet {NFT_TABLE} is already in use"
        )));
    }
    for family in families(ipv6) {
        let rules = ip_rules(family).await?;
        if rules.iter().any(|rule| {
            number(&rule["priority"]) == number_str(RULE_PRIORITY).ok()
                || number(&rule["table"]) == number_str(ROUTE_TABLE).ok()
        }) || ip_routes(family)
            .await?
            .iter()
            .any(|route| number(&route["table"]) == number_str(ROUTE_TABLE).ok())
        {
            return Err(io::Error::other(format!(
                "transparent policy route {family} conflicts with an existing priority or table"
            )));
        }
        if rules.iter().any(|rule| claims_mark(rule, mark)) {
            return Err(io::Error::other(format!(
                "transparent mark {mark:#010x} on {family} conflicts with an existing rule. Choose another --transparent-mark"
            )));
        }
    }
    Ok(())
}

async fn remove_objects(
    owner: &str,
    ipv6: bool,
    claimed: bool,
    routing: Routing,
) -> io::Result<()> {
    if !nft_has_table().await? {
        if !claimed {
            return Ok(());
        }
        // A full nft flush leaves policy routes. Reclaim the table before
        // removing them so a concurrent start cannot install its own rules.
        command("nft", &[&table_claim(owner)], None).await?;
    }
    let table = nft_json(&["list", "table", "inet", NFT_TABLE]).await?;
    let comment = format!("tg-ws-proxy-rs {owner}");
    if !table
        .iter()
        .any(|object| object["table"]["comment"] == comment)
    {
        if !claimed {
            return Ok(());
        }
        return Err(io::Error::other(format!(
            "nft table inet {NFT_TABLE} has a different owner"
        )));
    }
    command("nft", &["flush", "table", "inet", NFT_TABLE], None).await?;
    let mut result = Ok(());
    for family in families(ipv6) {
        result = result.and(remove_routing(family, routing).await);
    }
    result?;
    command("nft", &["delete", "table", "inet", NFT_TABLE], None).await?;
    Ok(())
}

async fn remove_routing(family: &str, routing: Routing) -> io::Result<()> {
    let mut batch = String::new();
    for rule in ip_rules(family).await? {
        if owned_rule(&rule, routing) {
            let scoped = match routing {
                Routing::Legacy => None,
                Routing::Scoped(mark) => Some((rule["iif"].as_str().unwrap(), mark)),
            };
            append_rule(&mut batch, "del", scoped);
        }
    }
    for route in ip_routes(family).await? {
        if owned_route(&route)
            && let Some(prefix) = route["dst"].as_str()
            && (prefix == "default") == (routing == Routing::Legacy)
        {
            append_route(&mut batch, "del", prefix);
        }
    }
    if !batch.is_empty() {
        ip_command(&[family, "-force", "-batch", "-"], Some(batch.as_bytes())).await?;
    }
    Ok(())
}

fn claims_mark(rule: &Value, mark: u32) -> bool {
    let mask = number(&rule["fwmask"]).unwrap_or(u32::MAX.into());
    let wanted = u64::from(mark) & mask;
    wanted != 0 && number(&rule["fwmark"]).is_some_and(|mark| mark & mask == wanted)
}

fn owned_rule(rule: &Value, routing: Routing) -> bool {
    let mask = number(&rule["fwmask"]).unwrap_or(u32::MAX.into());
    let priority = match routing {
        Routing::Legacy => LEGACY_RULE_PRIORITY,
        Routing::Scoped(_) => RULE_PRIORITY,
    };
    let owned = number(&rule["priority"]) == number_str(priority).ok()
        && number(&rule["table"]) == number_str(ROUTE_TABLE).ok()
        && number(&rule["protocol"]) == number_str(ROUTE_PROTOCOL).ok();
    owned
        && match routing {
            Routing::Legacy => {
                number(&rule["fwmark"]) == Some(LEGACY_MARK.into())
                    && mask == u64::from(LEGACY_MARK)
                    && rule["iif"].is_null()
                    && rule["ipproto"].is_null()
            }
            Routing::Scoped(mark) => {
                number(&rule["fwmark"]) == Some(mark.into())
                    && mask == u64::from(u32::MAX)
                    && rule["iif"].is_string()
                    && (matches!(rule["ipproto"].as_str(), Some("tcp" | "ipproto-6"))
                        || number(&rule["ipproto"]) == Some(libc::IPPROTO_TCP as u64))
            }
        }
}

fn owned_route(route: &Value) -> bool {
    number(&route["table"]) == number_str(ROUTE_TABLE).ok()
        && number(&route["protocol"]) == number_str(ROUTE_PROTOCOL).ok()
        && number(&route["type"]) == Some(libc::RTN_LOCAL.into())
        && route["dev"] == "lo"
}

fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| number_str(value.as_str()?).ok())
}

fn number_str(value: &str) -> Result<u64, ParseIntError> {
    value
        .strip_prefix("0x")
        .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16))
}

fn append_rule(batch: &mut String, action: &str, scoped: Option<(&str, u32)>) {
    if let Some((interface, mark)) = scoped {
        write!(
            batch,
            "rule {action} priority {RULE_PRIORITY} fwmark {mark:#x} iif {interface} ipproto tcp"
        )
        .unwrap();
    } else {
        write!(
            batch,
            "rule {action} priority {LEGACY_RULE_PRIORITY} fwmark {LEGACY_MARK:#x}/{LEGACY_MARK:#x}"
        )
        .unwrap();
    }
    writeln!(batch, " lookup {ROUTE_TABLE} protocol {ROUTE_PROTOCOL}").unwrap();
}

fn append_route(batch: &mut String, action: &str, prefix: &str) {
    writeln!(
        batch,
        "route {action} local {prefix} dev lo table {ROUTE_TABLE} proto {ROUTE_PROTOCOL}"
    )
    .unwrap();
}

async fn nft_has_table() -> io::Result<bool> {
    Ok(nft_json(&["list", "tables"])
        .await?
        .iter()
        .any(|object| object["table"]["family"] == "inet" && object["table"]["name"] == NFT_TABLE))
}

async fn nft_json(args: &[&str]) -> io::Result<Vec<Value>> {
    let mut json_args = vec!["-j"];
    json_args.extend_from_slice(args);
    let output: Value = serde_json::from_slice(&command("nft", &json_args, None).await?)?;
    output["nftables"]
        .as_array()
        .cloned()
        .ok_or_else(|| io::Error::other("invalid nft JSON"))
}

async fn ip_rules(family: &str) -> io::Result<Vec<Value>> {
    Ok(serde_json::from_slice(
        &ip_command(&["-j", "-N", family, "rule", "show"], None).await?,
    )?)
}

async fn ip_routes(family: &str) -> io::Result<Vec<Value>> {
    Ok(serde_json::from_slice(
        &ip_command(&["-j", "-N", family, "route", "show", "table", "all"], None).await?,
    )?)
}

async fn ip_command(args: &[&str], input: Option<&[u8]>) -> io::Result<Vec<u8>> {
    // An OpenWrt update can point /sbin/ip back at BusyBox even with ip-full installed.
    const IP_FULL: &str = "/usr/libexec/ip-full";
    let program = if fs::metadata(IP_FULL).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0) {
        IP_FULL
    } else {
        "ip"
    };
    command(program, args, input).await
}

async fn command(program: &str, args: &[&str], input: Option<&[u8]>) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| io::Error::other(format!("could not run {program}: {error}")))?;
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        if let Some(input) = input {
            let mut stdin = child.stdin.take().unwrap();
            // Read the tool's stderr even when it rejects the input early.
            if let Err(error) = stdin.write_all(input).await
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(error);
            }
        }
        child.wait_with_output().await
    })
    .await
    .map_err(|_| io::Error::other(format!("{program} {} timed out", args.join(" "))))??;
    if !output.status.success() {
        if program == "ip" && output.stderr.starts_with(b"BusyBox") {
            return Err(io::Error::other(
                "BusyBox ip lacks JSON support. Install iproute2 (ip-full on OpenWrt)",
            ));
        }
        return Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

pub(super) fn write_status(path: &Path, value: &Value) -> io::Result<()> {
    let suffix = format!("tmp-{:016x}", rand::random::<u64>());
    let temp = path.with_extension(suffix);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        serde_json::to_writer(&mut file, value)?;
        file.flush()?;
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
