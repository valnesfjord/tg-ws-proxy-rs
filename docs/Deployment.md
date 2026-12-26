# Deployment

## Docker

The upstream project publishes
[`valnesfjord/tg-ws-proxy-rs`](https://hub.docker.com/r/valnesfjord/tg-ws-proxy-rs)
for `linux/amd64` and `linux/arm64`. This fork does not publish a Docker image;
the upstream image does not contain this fork's changes or security fixes.

```bash
docker run -d --name tg-ws-proxy -p 1443:1443 valnesfjord/tg-ws-proxy-rs
```

The image is built `FROM scratch` and runs as UID 1000 — it contains the static
binary and a CA bundle, nothing else. Flags go after the image name, and every
flag also has a `TG_*` environment variable:

```bash
docker run -d --name tg-ws-proxy -p 1443:1443 \
  -e TG_SECRET=0123456789abcdef0123456789abcdef \
  -e TG_DEFAULT_DOMAINS=true \
  valnesfjord/tg-ws-proxy-rs --link-ip 203.0.113.10
```

Two things worth setting explicitly in a container:

- **`TG_SECRET`** — without it a fresh random secret is generated on every
  start, so the `tg://` link changes each time the container restarts.
- **`--link-ip`** — host auto-detection sees the container's bridge address
  (something like `172.17.0.2`), which nobody can reach. Pass the address
  clients should actually connect to. Using `--network host` avoids this
  instead.

## Router deployment

For the optional SOCKS5 listener and transparent routing with Forkop, see
[SOCKS5 and Forkop](Forkop.md) ([на русском](Forkop.ru.md)).

Run the proxy on your router without `--host` (or with `--host 0.0.0.0`) so it
accepts connections from all LAN devices:

```bash
tg-ws-proxy --port 1443
```

When no `--host` is given and a LAN IP can be auto-detected, the proxy binds
`0.0.0.0` (all interfaces) and uses the detected LAN IP in the generated
`tg://` link, so the link is actually reachable and you can share it with every
device on your network.

If auto-detection picks the wrong interface, override it explicitly:

```bash
tg-ws-proxy --host 0.0.0.0 --link-ip 192.168.1.1
```

> **Note:** Passing `--host 127.0.0.1` explicitly restricts connections to the
> machine running the proxy. Other devices on the network will not be able to
> connect unless you use `0.0.0.0` (or omit `--host` entirely) so it binds to
> the router's LAN IP.

On flash-tight routers, grab the `-upx` release asset — it is about 70% smaller
on disk. See [Building.md](Building.md#shrinking-the-binary-for-flash-constrained-devices)
for what that costs in RAM.

### OpenWrt package (recommended)

This repository installs the existing static musl release binary directly and
packages only the matching `luci-app-tg-ws-proxy-rs` integration as APK/IPK. It
provides a UCI-managed procd service and a BusyBox-compatible installer. Configure
it at **Services → Telegram WS Proxy (Rust)**; the Logging tab shows filtered entries
from the bounded OpenWrt `logd` ring buffer. See
[OpenWrtPackage.md](OpenWrtPackage.md) for local builds, installation,
configuration, upgrades, and rollback.

### Manual OpenWrt procd init script

Create `/etc/init.d/tg-ws-proxy-rs` (the `-rs` suffix keeps the script clear of
an upstream `tg-ws-proxy` package):

```sh
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=90
STOP=10

PROG=/usr/local/bin/tg-ws-proxy

start_service() {
    procd_open_instance
    procd_set_param command "$PROG" --host 0.0.0.0 --port 1443
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
```

```bash
chmod +x /etc/init.d/tg-ws-proxy-rs
/etc/init.d/tg-ws-proxy-rs enable
/etc/init.d/tg-ws-proxy-rs start
```

### Entware (Keenetic and other /opt routers)

Entware gets the same static musl binary and nothing else: there is no LuCI to
install into and no UCI to write, so the integration is one init script under
`/opt/etc/init.d` plus a config file, and the release's LuCI package is not
fetched at all. The installer detects the platform from `/opt/etc/opkg.conf`, so
the one-liner is the same one the OpenWrt section gives.

What it does on Entware:

- Reads the architecture from `opkg print-architecture` — the name Entware was
  installed from (`mipsel-3.4_kn`, `aarch64-3.10`, `x64-3.2`, …) — and maps it
  onto the matching musl release binary. `--arch` overrides the detection. A name
  with no release target is refused (ARMv5, 32-bit x86). Entware's ARMv7 feeds
  are soft-float builds reported as `armv7-3.2`, which map to `musleabihf`: a
  core without VFP is caught by the run check, not by the name.
- Downloads the archive and checks it against the release's `SHA256SUMS`, which
  is fetched from github.com even when `GH_MIRROR` serves the payload, and then
  *runs* it. Entware ships no `jsonfilter`, so the release API — and the digest
  that comes with it — is not available here: the manifest travels the same
  channel as the payload, which is why the run check is the gate that matters. A
  beta is therefore installed with `--channel beta --tag vX.Y.Z-beta.N`, the tag
  being what names a prerelease without the API.
- Writes `/opt/etc/tg-ws-proxy-rs/config.conf` and `secret.conf` (both `0600`).
  An existing secret is kept — it is what every device on the LAN is paired
  with — and so is an existing config, including its port.
- Sets `LINK_IP` to the bridge address found on `br0`/`br-lan` instead of
  leaving it to the binary's own detection, which on a router with a tunnel
  reports that tunnel's address (`100.90.x.x`) and yields a `tg://` link no
  phone can dial.
- Installs `/opt/etc/init.d/S99tg-ws-proxy-rs`, which `rc.unslung` sources at
  boot; the executable bit is the on/off switch.
- Stops another `tg-ws-proxy` (the Go port) when it holds the port,
  and clears that init script's executable bit while leaving its files and
  configuration in place. A failed install puts the bit back — the same
  treatment the OpenWrt path gives the 2.2.3 integration it supersedes.

After editing the configuration, restart the service and check its status:

```bash
/opt/etc/init.d/S99tg-ws-proxy-rs restart
/opt/etc/init.d/S99tg-ws-proxy-rs status
```

`status` prints the `tg://` link read back out of `/opt/var/log/tg-ws-proxy-rs.log`
(the previous run is kept beside it as `.log.1`, capped at its last 64 KiB when
a run went over 1 MiB). Backups land in
`/opt/var/tg-ws-proxy-backups/install-<stamp>`, three kept. Add extra flags in
`EXTRA_ARGS` in `/opt/etc/tg-ws-proxy-rs/config.conf`. For example, add
`--client-idle-timeout 600` for a ten-minute timeout.

### When no Cloudflare domain answers on Keenetic

On Keenetic, `nfqws-menu` can report «Ни один CF-домен не ответил» after
installing the binary. Its domain ranking runs `--check --default-domains`
with short timeouts. An empty ranking leaves the default list in place.
Run the probes directly on the router to see individual domain results:

```sh
/opt/bin/tg-ws-proxy-rs --check --default-domains
/opt/bin/tg-ws-proxy-rs --check --default-domains --cf-disable-tls
```

To test a single zone, replace `--default-domains` with `--cf-domain`
followed by your zone name. If the second probe prints `[OK ]` for a domain
that failed the first, that endpoint accepted WebSocket on port 80.
To use it, append `--cf-disable-tls` to the existing `EXTRA_ARGS` in
`/opt/etc/tg-ws-proxy-rs/config.conf` and run
`/opt/etc/init.d/S99tg-ws-proxy-rs restart`. Plain HTTP exposes the hostname
and MTProto connection metadata on the hop to Cloudflare.

For a report comparing the Rust and Go versions, include the Rust version,
routing flags, probe results and logs for one attempted client connection.
Remove the secret, proxy credentials and complete `tg://` links before sharing.
The Go startup banner alone shows which routes were configured.

## Configuration via environment

Every CLI flag has a matching `TG_*` variable, which is usually the easier way
to configure Docker and systemd units:

```bash
TG_HOST=0.0.0.0
TG_PORT=1443
TG_TRANSPARENT=false
TG_TRANSPARENT_INTERFACE=br-lan
TG_TRANSPARENT_MARK=0x01000000
# TG_TRANSPARENT_ALLOW_MARK=0x100,0x200  # Optional, use your router's exact WAN marks
TG_SECRET=0123456789abcdef0123456789abcdef
TG_LINK_IP=192.168.1.1
TG_LISTEN_FAKETLS_DOMAIN=www.yandex.ru
TG_FAKETLS_MASK=false
TG_FAKETLS_REPLAY_CACHE_SIZE=4096
TG_SOCKS_ENABLED=false
TG_SOCKS_HOST=127.0.0.1
TG_SOCKS_PORT=1080
TG_SOCKS_DC=-2:203.0.113.10
TG_POOL_SIZE=4
TG_POOL_AUTO_RENEW=false
TG_BUF_KB=256
TG_MAX_CONNECTIONS=64
TG_CLIENT_IDLE_TIMEOUT=900
TG_QUIET=true
TG_VERBOSE=false
TG_SKIP_TLS_VERIFY=false
TG_CF_DOMAIN=yourdomain.com
TG_CF_WORKER_DOMAIN=random-symbols-1234.username.workers.dev
TG_PINNED_UPSTREAM=
TG_PINNED_MEDIA_UPSTREAM=
TG_CF_BALANCE=false
TG_CF_DISABLE_TLS=false
TG_CF_HTTP_FALLBACK=false
TG_NO_H2=false
TG_CF_IP=104.16.1.1,2606:4700::1
TG_DEFAULT_DOMAINS=false
TG_CHECK=false
TG_FRONTING_DOMAIN=sprinthost.ru
TG_OUTBOUND_PROXY=socks5h://user:pass@192.168.1.1:1080
TG_NO_OUTBOUND_PROXY=false
TG_NO_PROXY=localhost,127.0.0.1
TG_IP_PREFERENCE=ipv4          # ipv4 (default) or ipv6 first
TG_IPV6_ENABLED=true           # false = strictly prohibit IPv6 destinations
TG_LOG_FILE=/var/log/tg-ws-proxy.log
TG_MTPROTO_PROXY=proxy.example.com:443:ddabcdef1234567890abcdef1234567890
```

`TG_IP_PREFERENCE` controls which family is started first for locally
resolved destinations. `TG_IPV6_ENABLED=false` is a strict override: it filters
IPv6 addresses and forces HTTP CONNECT/SOCKS5H destinations to be resolved
locally to IPv4. When IPv6 is enabled, those proxy protocols may perform remote
DNS themselves, so the remote proxy chooses the final destination family.

When `TG_OUTBOUND_PROXY` is not set, the standard `HTTPS_PROXY`, `ALL_PROXY`,
`HTTP_PROXY` and `NO_PROXY` variables are honored as well — see
[Fallbacks.md](Fallbacks.md#outbound-proxy).

## Linux policy routing

Use `--outbound-mark 0x100` or `TG_OUTBOUND_MARK=256` to set the socket mark
before each outbound TCP connection, including connections to HTTP and SOCKS
proxies. Firewall and policy routing rules can then match the mark from the
first packet. An explicit `0` also sets the socket option. Leave the field
empty in LuCI or omit the flag and variable to use the kernel default.

Linux 5.17 and later accept `CAP_NET_RAW` for `SO_MARK`. Earlier kernels
require `CAP_NET_ADMIN`. The OpenWrt package supplies `CAP_NET_RAW` through
ujail when an outbound mark is configured, adding `CAP_NET_BIND_SERVICE` when
a listener uses a privileged port.

The Docker image runs as UID 1000 by default. To run it with an effective
`CAP_NET_RAW` on Linux 5.17 or later, start the container as UID 0, drop the
default capabilities and add only `NET_RAW`. Configure the routing rules in
the network namespace where the process opens its sockets.

```bash
docker run -d --name tg-ws-proxy -p 1443:1443 \
  --user 0:0 --cap-drop ALL --cap-add NET_RAW \
  -e TG_OUTBOUND_MARK=0x100 valnesfjord/tg-ws-proxy-rs
```

## Windows console — no garbled characters

On Windows the console does not enable ANSI/VT colour codes by default, which
caused log lines to show symbols like `←[32m` around the log level. This is
fixed: ANSI escape codes are automatically disabled when running on Windows or
when stderr is not a terminal (e.g. output is piped or redirected).

If you prefer completely clean logs or want to capture them to a file, use
`--log-file`:

```bash
tg-ws-proxy --log-file proxy.log
# or
set TG_LOG_FILE=proxy.log && tg-ws-proxy
```
