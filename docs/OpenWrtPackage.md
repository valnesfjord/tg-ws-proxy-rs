# OpenWrt installation

OpenWrt uses the normal static musl binaries already published by this project.
The proxy binary is **not** wrapped in APK/IPK. Only the architecture-independent
LuCI and service integration is packaged:

- OpenWrt 25.12+: `luci-app-tg-ws-proxy-rs` APK (`noarch` metadata);
- OpenWrt 24.10: `luci-app-tg-ws-proxy-rs` IPK (`all` metadata).

Every installed path carries the `-rs` suffix. An unrelated upstream
`tg-ws-proxy` package owns the unsuffixed names on some routers, and this port
must never claim or overwrite them; see
[Upgrading from 2.2.3](#upgrading-from-223).

The single package recipe declares `PKGARCH:=all`. OpenWrt 25.12's package
backend converts that declaration to APK's native `noarch` metadata; the 24.10
backend keeps IPK's `all` metadata.

The installer and package hooks leave firewall policy to the administrator.
Enabling [transparent Telegram](#transparent-telegram) starts the binary with
permission to manage its own TPROXY table and policy routes.

## IPv4 and IPv6

The **Telegram DC overrides** field accepts both `DC:IPv4` and `DC:IPv6`, for
example `2:149.154.167.220` or `2:2001:db8::1`. Multiple entries for one DC
allow both families to be configured; the preferred family is selected first
when a local IPv6 route exists. Built-in direct Telegram WebSocket bootstrap
addresses remain IPv4-only, so add both actual endpoints as separate entries
for a DC when you want IPv6 preference to apply to that direct route.

The LuCI **Routing** tab has two independent options. **Preferred IP family**
chooses IPv4-first (default) or IPv6-first when local DNS returns both; the
connector starts the preferred family first and staggers fallback attempts.
**Allow IPv6** is the strict switch. Disable it to reject IPv6 candidates and
explicit IPv6 destinations. It also overrides HTTP CONNECT/SOCKS5H remote DNS
by resolving destination names locally and passing an IPv4 address to the
proxy. The service passes these options as `TG_IP_PREFERENCE` and
`TG_IPV6_ENABLED`.

## Transparent Telegram

Install `ip-full` and `kmod-nft-tproxy` from the router's firmware feed. The
mode uses the `nft` command supplied by firewall4. Both the init script and
the proxy prefer `/usr/libexec/ip-full` when executable, even if a BusyBox
update changed `/sbin/ip`. You can leave the system symlink alone. On other
installations the proxy uses `ip` from `PATH`.

In LuCI, enable
**Transparent Telegram mode**, choose the incoming LAN devices (default
`br-lan`), then Save & Apply. Turn off the proxy inside Telegram. The service
uses the configured listen port and shows its last route measurements in LuCI.

The equivalent Linux CLI is:

```sh
sudo tg-ws-proxy --transparent --transparent-interface br-lan
```

To serve MTProto clients at the same time, set **Separate interception port**
(UCI `transparent_port`) to a different port, such as 1444. **Listen port**
then serves authenticated MTProto and LuCI shows its connection links.
The equivalent CLI is `sudo tg-ws-proxy --port 1443 --transparent-port 1444`.
For environment-based configuration use `TG_PORT=1443` and
`TG_TRANSPARENT_PORT=1444`, leaving `TG_TRANSPARENT` unset.

For interception alone, use `TG_TRANSPARENT=true` and `TG_TRANSPARENT_INTERFACE=br-lan,br-guest` for
service environments. List only devices whose clients should use the bridge.
The process needs `CAP_NET_ADMIN` and JSON-capable `nft` and iproute2 commands.
The selected LAN firewall zones must accept the intercepted traffic as input.
UDP calls and traffic originating on the router follow the normal network path.
Interception covers Telegram's published ranges, individual addresses from the
built-in DC map, and addresses explicitly mapped with `--socks-dc`.

The binary manages its own `inet tg_ws_proxy_rs` table, routing table `10443`
and rule priority `727`. Policy routing matches the interception mark
exactly on TCP received from the selected devices. The mark defaults to
`0x01000000`. If another service uses that bit, choose one unused bit in
**Transparent firewall mark** in LuCI and Save & Apply. For the CLI or a
service environment, set `--transparent-mark 0x04000000` or
`TG_TRANSPARENT_MARK=0x04000000` and restart the service. LuCI saves the value
as the UCI option `transparent_mark`.

Table `10443` contains only local routes for the Telegram destinations above. DNS and DoT
on ports 53 and 853 use the router's DNS rules. Earlier destination translation
always takes precedence. By default, the proxy also skips marked packets. The mode
uses `/var/run/tg-ws-proxy-rs` for the process lock, firewall ownership and
route status. The OpenWrt service prepares that directory for its dedicated
user. A failed apply is rolled back. After an abrupt exit, the next start
removes the previous instance's objects. New connections bypass the table
while the transparent socket is absent. After a full firewall flush, restart
the proxy service to restore interception.

Run `tg-ws-proxy --transparent --check` to measure without binding or changing
the firewall. It succeeds when at least one allowed route answers an MTProto
request. Run `/etc/init.d/tg-ws-proxy-rs pick` to refresh a running OpenWrt
instance. See [route selection](Fallbacks.md#transparent-mode) for the TCP
shortcut and how manual pins interact with it.

On a Linux development host, `sudo bash tests/transparent-netns.sh
path/to/tg-ws-proxy` verifies interception and rollback with local fake DCs in
isolated namespaces. It requires iproute2, nftables, Python 3 and OpenSSL.

### WAN selection with mwan3

If mwan3 marks every LAN packet before interception, Telegram can stay on
**Connecting** even when the router's own route checks succeed. To let the
proxy handle Telegram traffic on selected WANs, add each incoming packet mark
under **Allowed incoming packet marks** in LuCI. For example, on a router
that uses `0x100` and `0x200`, add these lines to the main UCI section or
set the equivalent CLI flag `--transparent-allow-mark 0x100,0x200`.

```uci
list transparent_allow_mark '0x100'
list transparent_allow_mark '0x200'
```

Use the complete packet mark (`meta mark`) at the proxy's prerouting hook.
The connection mark (`ct mark`) shown by conntrack can differ. For example,
`0x100` only matches `0x100`. A packet marked `0x40000100` needs its own
entry. Check what the extra bit means before allowing it. Leave VPN and
blocking marks out of the list and keep the interception bit unused.

Unmarked traffic stays eligible. When TPROXY accepts the packet, the proxy
sets its packet mark to `--transparent-mark` for local delivery and preserves
the other connection mark bits. The list does not select an outbound WAN.

If you restore connection marks before TPROXY, use a mask that excludes the
interception bit. For example, with the default bit, copying the entire
`ct mark` back to the packet can turn `0x100` into `0x01000100` after the
first SYN. Later packets then bypass the proxy. The standard mwan3 rules
already limit restoration to their WAN mask.

Restart the service and reconnect Telegram to test a new connection.

## Installed files

The release binary is installed directly as:

```text
/usr/bin/tg-ws-proxy-rs
```

The archive itself holds `tg-ws-proxy`, the name the binary has on every other
platform and in existing scripts; only the OpenWrt integration renames it, so
that it cannot collide with the upstream package. `install.sh` does the rename.
Installing by hand means doing it yourself:

```sh
tar -xzf tg-ws-proxy-<target>.tar.gz -C /tmp
mv /tmp/tg-ws-proxy /usr/bin/tg-ws-proxy-rs
```

The LuCI/integration package owns:

```text
/etc/init.d/tg-ws-proxy-rs
/etc/config/tg-ws-proxy-rs
/etc/capabilities/tg-ws-proxy-rs.json
/lib/upgrade/keep.d/luci-app-tg-ws-proxy-rs
/usr/share/luci/menu.d/luci-app-tg-ws-proxy-rs.json
/usr/share/rpcd/acl.d/luci-app-tg-ws-proxy-rs.json
/usr/share/ucitrack/luci-app-tg-ws-proxy-rs.json
/www/luci-static/resources/view/tg-ws-proxy-rs/settings.js
```

`/etc/config/tg-ws-proxy-rs` is a conffile. Package upgrades preserve it. Secret
generation and legacy logging migration run from versioned OpenWrt installation
hooks or `install.sh`; the procd init script only reads UCI and starts the
process.

For firmware upgrades, check `sysupgrade -l | grep tg-ws-proxy-rs` before
flashing. The LuCI package adds the binary, init script, startup links,
capabilities and LuCI files to the backup list. After restoring, check
the service account and dependencies on the new firmware. You may need
to reinstall `procd-ujail` and, for transparent mode, `ip-full` and
`kmod-nft-tproxy`. Check the service with `/etc/init.d/tg-ws-proxy-rs status`.

## Service privileges

The package creates a dedicated `tg-ws-proxy-rs` user and group, and procd
starts the proxy with that identity. The root-owned init script reads the UCI
config and passes its settings to the process, so the secret can remain in a
root-only `0600` file. If the account is missing or has root IDs, the service
refuses to start rather than letting procd fall back to root.

For the default ports the regular MTProto and SOCKS5 listeners run without
effective Linux capabilities. If the
MTProto port or an enabled SOCKS5 port is below 1024, procd uses `procd-ujail`
to grant only `CAP_NET_BIND_SERVICE` and set `no_new_privs`. The helper remains
a root-owned supervisor while the proxy itself runs as the dedicated user.
This setup uses ujail as a capability launcher; it does not create a filesystem
or network namespace. The package depends on `procd-ujail`, so the device needs
that package available when installing or upgrading.

The capability profile belongs to the LuCI package, not the raw binary. Neither
the installer nor a manual binary replacement needs `setcap`; procd applies the
profile on each start. Port 443 must still be free: OpenWrt's web interface may
already be listening there.

## Release assets

Each GitHub release contains the existing regular and UPX Linux musl archives
for these Rust targets:

- `aarch64-unknown-linux-musl`;
- `armv7-unknown-linux-musleabihf`;
- `armv7-unknown-linux-musleabi` — soft-float, for the ARMv7 cores OpenWrt
  builds without an FPU: `arm_cortex-a9` (bcm53xx) and `arm_cortex-a7`. The
  `musleabihf` binary dies with `SIGILL` there;
- `mips-unknown-linux-musl`;
- `mipsel-unknown-linux-musl`;
- `x86_64-unknown-linux-musl`.

It additionally contains one LuCI APK, one LuCI IPK and a shared `SHA256SUMS`
covering all twelve Linux archives and both LuCI packages. There are no core APKs,
core IPKs, per-router optimization wrappers or package feeds.

## Install or upgrade

Run on the router as root:

```sh
wget -O /tmp/tg-ws-proxy-install.sh https://raw.githubusercontent.com/Dmitry-akva/tg-ws-proxy-rs/main/install.sh
vi /tmp/tg-ws-proxy-install.sh
sh /tmp/tg-ws-proxy-install.sh
```

Do not pipe an unreviewed remote script directly into a shell. The regular binary is the default. UPX is an explicit choice because it saves
flash space at the cost of higher non-evictable runtime memory:

```sh
sh /tmp/tg-ws-proxy-install.sh --upx
```

Install the latest beta, optionally with UPX:

```sh
sh /tmp/tg-ws-proxy-install.sh --channel beta --upx
```

Environment equivalents are available for automation:

```sh
TG_WS_PROXY_RELEASE_CHANNEL=beta TG_WS_PROXY_UPX=1 sh install.sh
```

Set `TG_WS_PROXY_REPOSITORY=owner/repository` to test a fork release. Set
`GH_MIRROR=https://mirror.example` when GitHub release downloads need a mirror.
The mirror may provide payload files, but their expected immutable SHA-256
digests are always read from `api.github.com`.

The installer:

1. detects APK/opkg and maps `DISTRIB_ARCH` to the compatible Rust musl target;
2. selects the regular or `-upx` archive and the matching LuCI APK/IPK;
3. verifies both against the SHA-256 digests supplied by the GitHub release API;
4. extracts the archive and runs the staged binary with `--version` before
   touching the running service;
5. backs up the previous binary, UCI config and service state under
   `/root/tg-ws-proxy-backups/`;
6. installs the LuCI package, migrates a known manual `TG_*` configuration and
   atomically replaces `/usr/bin/tg-ws-proxy-rs`;
7. enables/restarts procd and verifies both the process and listening socket.

Only the three newest installer backup directories are retained after a
successful installation. Process command and environment snapshots are captured
only when importing a pre-existing manual installation without a UCI config.

If the new service cannot start, the previous binary, LuCI files, capability
profile, UCI config and service state are restored. A previous release that ran
as root therefore runs as root again after a rollback. A newly introduced LuCI
package is removed as well. An already-installed package's metadata may remain
upgraded because neither APK nor opkg guarantees that the previous package
artifact is locally available. The next installer run reinstalls the package
even if its version did not change, so its files match the package again.

## Upgrading from 2.2.3

Release 2.2.3 installed `/usr/bin/tg-ws-proxy`, `/etc/init.d/tg-ws-proxy`,
`/etc/config/tg-ws-proxy` and the package `luci-app-tg-ws-proxy`. On a router
that also runs the unrelated upstream `tg-ws-proxy` package those names are
already taken: opkg refuses the install with `trying to overwrite
etc/config/tg-ws-proxy owned by tg-ws-proxy`, and since the installer writes the
binary itself, `/usr/bin/tg-ws-proxy` was replaced without the package manager
noticing. From 2.2.4 on, every installed path is suffixed with `-rs`.

`install.sh` moves an existing installation over when `luci-app-tg-ws-proxy` is
installed and no other package claims `/etc/init.d/tg-ws-proxy` or
`/etc/config/tg-ws-proxy`:

1. stops the 2.2.3 service, which binds the same port;
2. installs `luci-app-tg-ws-proxy-rs` plus the binary, then copies
   `/etc/config/tg-ws-proxy` to `/etc/config/tg-ws-proxy-rs` with the secret and
   every setting intact — after the package install, so that no APK/opkg
   conffile policy decides which copy survives;
3. verifies the process, the listening socket and the LuCI files;
4. only then removes `luci-app-tg-ws-proxy`, `/etc/config/tg-ws-proxy` and
   `/usr/bin/tg-ws-proxy`.

Failing anywhere before step 4 restores the 2.2.3 binary, config and service
state, and keeps the backup under `/root/tg-ws-proxy-backups/`.

Step 4 is skipped, with a message, in every case where removal could destroy
something the installer did not replace: a `/usr/bin/tg-ws-proxy` owned by
another package (reinstall that package if 2.2.3 overwrote its binary), a
package removal that fails, a `/etc/config/tg-ws-proxy` that was not carried
over because `/etc/config/tg-ws-proxy-rs` already existed, and a 2.2.3 process
that is still running — that last one could otherwise be the process holding the
listening port the readiness check just matched.

Nothing is migrated when `luci-app-tg-ws-proxy` is absent, because the
unsuffixed files are then either not package-managed or not this project's. To
carry a hand-managed configuration over, copy it before installing:

```sh
cp /etc/config/tg-ws-proxy /etc/config/tg-ws-proxy-rs
```

The LuCI page moves from **Services → Telegram WS Proxy** to
**Services → Telegram WS Proxy (Rust)**.

## Local assets

When the router cannot reach GitHub, download the files **on a computer**
that can. From one [release](https://github.com/Dmitry-akva/tg-ws-proxy-rs/releases),
save these three assets into an empty directory, preserving their filenames:

- The `tg-ws-proxy-*.tar.gz` for your router's CPU (for example,
  `tg-ws-proxy-mips-unknown-linux-musl-upx.tar.gz` for big-endian MIPS with UPX).
- The separate `luci-app-tg-ws-proxy-rs` package for your firmware:
  download the `.apk` for OpenWrt 25.12+ or the `.ipk` for OpenWrt 24.10.
- `SHA256SUMS`, which the installer reads from the archive's directory.

In that directory, save a copy of the installer itself. The one-line online
install streams it directly to the shell. Use the tag of the release you chose:

```sh
TAG=v2.7.2
curl -fL "https://raw.githubusercontent.com/Dmitry-akva/tg-ws-proxy-rs/$TAG/install.sh" -o install.sh
```

With one archive and one LuCI package in the directory, run the following
**on the computer**. Set `ROUTER` to your router's SSH address. The transfer
uses ordinary SSH, which also works on images without SFTP:

```bash
ROUTER=root@openwrt.lan
ARCHIVE=$(basename ./tg-ws-proxy-*.tar.gz)
LUCI=$(basename ./luci-app-tg-ws-proxy-rs*.*pk)

for file in install.sh SHA256SUMS "$ARCHIVE" "$LUCI"; do
  ssh "$ROUTER" "cat > /tmp/$file" < "$file" || exit 1
done
ssh "$ROUTER" "sh /tmp/install.sh \
  --archive /tmp/$ARCHIVE --luci-package /tmp/$LUCI"
```

For a fully offline router, install the LuCI package's OpenWrt dependencies
(`luci-base` and `procd-ujail`, including their dependencies) beforehand.

`--dry-run`, `--arch` and `--package-manager` are available for deterministic
asset-resolution checks without installation.

## Package trust

The LuCI APK is intentionally installed with `--allow-untrusted`; this project
does not operate an APK signing-key lifecycle. The installer does not perform a
misleading strict-signature attempt first. Remote installation verifies the
immutable SHA-256 digest returned by the GitHub release API before invoking APK;
local installation uses the supplied `SHA256SUMS`. In this model, repository
control and GitHub API HTTPS are the source-authentication boundary. A download
mirror can supply an asset but cannot supply or override its expected digest.

IPK installation uses ordinary `opkg install`. Because the IPK contains only
architecture-independent integration files, no `--force-architecture` bypass is
required.

## Configure and operate

Open:

```text
Services → Telegram WS Proxy (Rust)
```

The page exposes UCI settings, status/control actions and a live filtered view of
the bounded OpenWrt `logd` ring buffer. The log-level selector maps to
`off|error|warn|info|debug|trace`; application debug/trace can be enabled without
turning on dependency-crate noise.

The status block shows the version `/usr/bin/tg-ws-proxy-rs --version` reports,
or says that the binary is missing or does not run on this router. A stopped
service whose TCP port is held by another program is reported as such, see
[Troubleshooting](#troubleshooting).

Example UCI changes:

```sh
uci set tg-ws-proxy-rs.main.enabled='1'
uci set tg-ws-proxy-rs.main.host='0.0.0.0'
uci set tg-ws-proxy-rs.main.port='3443'
uci set tg-ws-proxy-rs.main.outbound_proxy='socks5h://127.0.0.1:5330'
uci set tg-ws-proxy-rs.main.log_level='info'
uci commit tg-ws-proxy-rs
/etc/init.d/tg-ws-proxy-rs restart
```

The secret is persistent in `/etc/config/tg-ws-proxy-rs`; do not include that
file in public logs.

## Troubleshooting

### The service stays STOPPED and Start does not help

The proxy exits at once when its TCP port is already taken, and procd only sees
that it stopped. The LuCI status says when another program holds the port. Most
often that is the upstream `tg-ws-proxy` package, which listens on 1443 by
default as well. Stop and disable it, or move one of the two to another port:

```sh
/etc/init.d/tg-ws-proxy stop
/etc/init.d/tg-ws-proxy disable
```

### `apk add` fails with `breaks: world[…><Q1…]`

```text
ERROR: unable to select packages:
  tg-ws-proxy-0.9.3-r2:
    breaks: world[tg-ws-proxy><Q16ikvzQeX+6jdG5KlIoCXgdFp9jw=]
```

The package to fix is the one named in the error, not `luci-app-tg-ws-proxy-rs`.
`apk add ./file.apk` pins that exact file in `/etc/apk/world` (the `><Q1…`
part). Once the installed package no longer matches the pin, apk refuses every
transaction, whatever it was asked to install. Remove that package if it is not
needed:

```sh
apk del tg-ws-proxy
```

or keep it and drop the pin:

```sh
sed -i 's/^tg-ws-proxy><.*/tg-ws-proxy/' /etc/apk/world
```

## Uninstall

Remove the LuCI/integration package and the separately managed binary:

```sh
if command -v apk >/dev/null 2>&1; then
  apk del luci-app-tg-ws-proxy-rs
else
  opkg remove luci-app-tg-ws-proxy-rs
fi
rm -f /usr/bin/tg-ws-proxy-rs
```

Package-manager removal may preserve the modified UCI conffile. Delete it only
when its secret and settings are intentionally no longer needed.

## Build and validate the LuCI packages

Use the matching official SDK; no application binary is compiled or packaged:

```bash
openwrt/build-luci-package.sh \
  --sdk /path/to/openwrt-sdk-25.12.5 \
  --format apk

openwrt/build-luci-package.sh \
  --sdk /path/to/openwrt-sdk-24.10.5 \
  --format ipk
```

The script copies the single recipe into the SDK, invokes the normal OpenWrt
package target and validates package name, version and architecture metadata.
The stable package version is read from `Cargo.toml`; `--version` remains
available for release CI to supply APK/IPK-compatible beta versions.
Repository checks are:

```bash
shellcheck install.sh openwrt/build-luci-package.sh openwrt/luci-app/root/etc/init.d/tg-ws-proxy-rs \
  openwrt/luci-app/root/etc/uci-defaults/95_luci-tg-ws-proxy-rs openwrt/tests/*.sh
node --check openwrt/luci-app/htdocs/luci-static/resources/view/tg-ws-proxy-rs/settings.js
openwrt/tests/run.sh
```
