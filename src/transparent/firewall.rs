//! Mark only packets for which the kernel found a transparent socket. After
//! an unclean exit the rules can still be present, but new packets then
//! continue through the router until the next start removes our old objects.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::num::ParseIntError;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::warn;

use crate::config::Config;
use crate::inbound::socks::{TELEGRAM_RANGES, is_telegram};

const STATE_DIR: &str = "/var/run/tg-ws-proxy-rs";
const NFT_TABLE: &str = "tg_ws_proxy_rs";
const MARK: u32 = 0x20000000;
const MARK_MATCH: &str = "0x20000000/0x20000000";
const ROUTE_TABLE: &str = "10443";
const RULE_PRIORITY: &str = "10443";
const ROUTE_PROTOCOL: &str = "242";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn validate(config: &Config) -> Result<(), String> {
    if config.socks_enabled || config.listen_faketls_domain.is_some() || config.check_listener {
        return Err("--transparent is a standalone listener (use --check to probe routes)".into());
    }
    if config.port == 0 {
        return Err("--transparent requires a nonzero --port".into());
    }
    if config.outbound_mark.is_some_and(|mark| mark & MARK != 0) {
        return Err("--outbound-mark overlaps the transparent interception bit 0x20000000".into());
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
    namespace: u64,
    start_ticks: u64,
    claimed: bool,
    journal_path: PathBuf,
    status_path: PathBuf,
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
                remove_objects(owner, v6, claimed).await?;
                fs::remove_file(&journal_path)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        remove_file(&status_path)?;

        let owner = format!("{:016x}", rand::random::<u64>());
        let claim = table_claim(&owner);
        let rules = ruleset(config, v6);
        check_available(v6).await?;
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
            namespace,
            start_ticks,
            claimed: false,
            journal_path,
            status_path,
        };
        firewall.write_journal()?;
        if let Err(error) = firewall.apply(&claim, &rules).await {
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
                "start_ticks": self.start_ticks, "claimed": self.claimed,
            }),
        )
    }

    async fn apply(&mut self, claim: &str, rules: &str) -> io::Result<()> {
        // State directories can differ between mounts that share a network
        // namespace. Only the owner of the nft table may add policy routes.
        command("nft", &[claim], None).await?;
        self.claimed = true;
        self.write_journal()?;
        for family in families(self.v6) {
            change_route(family, "add").await?;
            change_rule(family, "add").await?;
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
        remove_objects(&self.owner, self.v6, self.claimed).await?;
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

fn ruleset(config: &Config, ipv6: bool) -> String {
    let mut interfaces = config.transparent_interface.clone();
    interfaces.sort_unstable();
    interfaces.dedup();
    let interfaces = interfaces
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut table =
        format!("add set inet {NFT_TABLE} lan {{ type ifname; elements = {{ {interfaces} }}; }}\n");
    let exact = super::mapped_destinations(config)
        .map(|(_, ip)| ip)
        .filter(|&ip| !is_telegram(ip))
        .collect::<BTreeSet<_>>();
    for (version, family) in [(4, "ip"), (6, "ip6")]
        .into_iter()
        .take(if ipv6 { 2 } else { 1 })
    {
        let networks = TELEGRAM_RANGES
            .iter()
            .filter(|(addr, _)| addr.is_ipv4() == (version == 4))
            .map(|(addr, prefix)| format!("{addr}/{prefix}"))
            .chain(
                exact
                    .iter()
                    .filter(|addr| addr.is_ipv4() == (version == 4))
                    .map(ToString::to_string),
            )
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(table, "add set inet {NFT_TABLE} {family}_telegram {{ type ipv{version}_addr; flags interval; elements = {{ {networks} }}; }}").unwrap();
    }
    writeln!(table, "add chain inet {NFT_TABLE} prerouting {{ type filter hook prerouting priority -90; policy accept; }}").unwrap();
    let rule = format!("add rule inet {NFT_TABLE} prerouting");
    for expression in [
        "iifname != @lan return",
        "meta l4proto != tcp return",
        "meta mark != 0 return",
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
        let port = config.port;
        let redirect = format!("tproxy {family} to {local}:{port}");
        writeln!(table, "{rule} {family} daddr @{family}_telegram meta l4proto tcp ct mark & {MARK:#x} != 0 {redirect} meta mark set {MARK:#x} accept").unwrap();
        writeln!(table, "{rule} {family} daddr @{family}_telegram ct state new tcp flags & (syn | ack) == syn {redirect} ct mark set ct mark | {MARK:#x} meta mark set {MARK:#x} accept").unwrap();
    }
    table
}

async fn check_available(ipv6: bool) -> io::Result<()> {
    if nft_has_table().await? {
        return Err(io::Error::other(format!(
            "nft table inet {NFT_TABLE} is already in use"
        )));
    }
    for family in families(ipv6) {
        if ip_rules(family).await?.iter().any(|rule| {
            number(&rule["priority"]) == number_str(RULE_PRIORITY).ok()
                || number(&rule["table"]) == number_str(ROUTE_TABLE).ok()
                || number(&rule["fwmark"]).is_some_and(|mark| mark & u64::from(MARK) != 0)
        }) || ip_routes(family)
            .await?
            .iter()
            .any(|route| number(&route["table"]) == number_str(ROUTE_TABLE).ok())
        {
            return Err(io::Error::other(format!(
                "transparent policy route {family} conflicts with an existing mark, priority or table"
            )));
        }
    }
    Ok(())
}

async fn remove_objects(owner: &str, ipv6: bool, claimed: bool) -> io::Result<()> {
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
        let rule = match ip_rules(family).await {
            Ok(rules) if rules.iter().any(owned_rule) => change_rule(family, "del").await,
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        let route = match ip_routes(family).await {
            Ok(routes) if routes.iter().any(owned_route) => change_route(family, "del").await,
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        result = result.and(rule).and(route);
    }
    result?;
    command("nft", &["delete", "table", "inet", NFT_TABLE], None).await?;
    Ok(())
}

fn owned_rule(rule: &Value) -> bool {
    number(&rule["priority"]) == number_str(RULE_PRIORITY).ok()
        && number(&rule["table"]) == number_str(ROUTE_TABLE).ok()
        && number(&rule["protocol"]) == number_str(ROUTE_PROTOCOL).ok()
        && number(&rule["fwmark"]) == Some(MARK.into())
        && number(&rule["fwmask"]) == Some(MARK.into())
}

fn owned_route(route: &Value) -> bool {
    number(&route["table"]) == number_str(ROUTE_TABLE).ok()
        && number(&route["protocol"]) == number_str(ROUTE_PROTOCOL).ok()
        && number(&route["type"]) == Some(libc::RTN_LOCAL.into())
        && route["dst"] == "default"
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

async fn change_rule(family: &str, action: &str) -> io::Result<()> {
    command(
        "ip",
        &[
            family,
            "rule",
            action,
            "priority",
            RULE_PRIORITY,
            "fwmark",
            MARK_MATCH,
            "lookup",
            ROUTE_TABLE,
            "protocol",
            ROUTE_PROTOCOL,
        ],
        None,
    )
    .await?;
    Ok(())
}

async fn change_route(family: &str, action: &str) -> io::Result<()> {
    command(
        "ip",
        &[
            family,
            "route",
            action,
            "local",
            "default",
            "dev",
            "lo",
            "table",
            ROUTE_TABLE,
            "proto",
            ROUTE_PROTOCOL,
        ],
        None,
    )
    .await?;
    Ok(())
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
        &command("ip", &["-j", "-N", family, "rule", "show"], None).await?,
    )?)
}

async fn ip_routes(family: &str) -> io::Result<Vec<Value>> {
    Ok(serde_json::from_slice(
        &command(
            "ip",
            &["-j", "-N", family, "route", "show", "table", "all"],
            None,
        )
        .await?,
    )?)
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
