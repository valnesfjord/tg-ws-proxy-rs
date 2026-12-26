#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2317,SC2329 # Globals and apk/opkg stubs are consumed by functions sourced from install.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALLER="$ROOT/install.sh"
[[ -x "$INSTALLER" ]] || { printf 'FAIL: install.sh is missing or not executable\n' >&2; exit 1; }

help="$($INSTALLER --help)"
for token in '--archive' '--luci-package' '--upx' '--channel' 'stable' 'beta' 'apk' 'opkg'; do
    [[ "$help" == *"$token"* ]] || { printf 'FAIL: installer help misses %s\n' "$token" >&2; exit 1; }
done
if grep -Eq '(^|[[:space:]])install[[:space:]]+-m' "$INSTALLER"; then
    printf 'FAIL: installer requires the absent OpenWrt install command\n' >&2
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
: > "$tmp/core.tar.gz"
: > "$tmp/core-upx.tar.gz"
: > "$tmp/luci.apk"
: > "$tmp/luci.ipk"

out="$($INSTALLER --dry-run --archive "$tmp/core.tar.gz" --luci-package "$tmp/luci.apk" \
    --arch aarch64_cortex-a53 --package-manager apk)"
[[ "$out" == *'package_manager=apk'* && "$out" == *'target=aarch64-unknown-linux-musl'* && "$out" == *'variant=regular'* ]] || {
    printf 'FAIL: APK dry-run did not resolve regular AArch64 binary\n' >&2
    exit 1
}
out="$($INSTALLER --dry-run --archive "$tmp/core-upx.tar.gz" --luci-package "$tmp/luci.ipk" \
    --arch x86_64 --package-manager opkg)"
[[ "$out" == *'package_manager=opkg'* && "$out" == *'target=x86_64-unknown-linux-musl'* && "$out" == *'variant=upx'* ]] || {
    printf 'FAIL: IPK dry-run did not retain UPX selection\n' >&2
    exit 1
}
if out="$($INSTALLER --dry-run --archive "$tmp/core-upx.tar.gz" --luci-package "$tmp/core-upx.tar.gz" \
    --arch mips_24kc --package-manager opkg 2>&1)"; then
    printf 'FAIL: binary tarball accepted as the LuCI package\n' >&2
    exit 1
fi
[[ "$out" == *'separate luci-app-tg-ws-proxy-rs .ipk release asset'* ]]

export TG_WS_PROXY_TEST_MODE=1
# shellcheck source=/dev/null
source "$INSTALLER"

(
    BACKUP_DIR="$tmp/legacy-mark"
    mkdir -p "$BACKUP_DIR"
    OLD_CONFIG=0
    ensure_secret() { return 0; }
    uci() {
        if [[ $2 == set && $3 == tg-ws-proxy-rs.main.outbound_mark=* ]]; then
            migrated="${3##*=}"
        fi
    }
    printf '%s\n' TG_OUTBOUND_MARK=0x22 > "$BACKUP_DIR/process.env"
    migrate_manual_config
    [[ $migrated == 0x22 ]]
    for form in separate equals; do
        if [[ $form == separate ]]; then printf '%s\n' --outbound-mark 0x100
        else printf '%s\n' --outbound-mark=0x100; fi > "$BACKUP_DIR/process.cmd"
        migrate_manual_config
        [[ $migrated == 0x100 ]] || { printf 'FAIL: command-line mark lost\n' >&2; exit 1; }
    done
)

for mapping in \
    aarch64_cortex-a53:aarch64-unknown-linux-musl \
    arm_cortex-a7_neon-vfpv4:armv7-unknown-linux-musleabihf \
    arm_cortex-a9_vfpv3-d16:armv7-unknown-linux-musleabihf \
    arm_cortex-a9:armv7-unknown-linux-musleabi \
    arm_cortex-a7:armv7-unknown-linux-musleabi \
    mips_24kc:mips-unknown-linux-musl \
    mipsel_24kc:mipsel-unknown-linux-musl \
    x86_64:x86_64-unknown-linux-musl; do
    arch="${mapping%%:*}"
    target="${mapping#*:}"
    [[ "$(binary_target "$arch")" == "$target" ]] || {
        printf 'FAIL: %s did not map to %s\n' "$arch" "$target" >&2
        exit 1
    }
done
if binary_target arm_arm1176jzf-s_vfp >/dev/null 2>&1; then
    printf 'FAIL: unsupported ARMv6 target was accepted\n' >&2
    exit 1
fi

TARGET=aarch64-unknown-linux-musl
USE_UPX=0
[[ "$(binary_archive_name)" == tg-ws-proxy-aarch64-unknown-linux-musl.tar.gz ]] || {
    printf 'FAIL: regular archive name is wrong\n' >&2; exit 1;
}
USE_UPX=1
[[ "$(binary_archive_name)" == tg-ws-proxy-aarch64-unknown-linux-musl-upx.tar.gz ]] || {
    printf 'FAIL: UPX archive name is wrong\n' >&2; exit 1;
}

# `musleabi` is a prefix of `musleabihf`, and the hard-float archive is listed
# first here: a lookup by target stem would hand a router without VFP the build
# that dies on it.
for variant in '' -upx; do
    want="tg-ws-proxy-armv7-unknown-linux-musleabi$variant.tar.gz"
    got="$(
        release_asset_urls() {
            printf 'https://example.invalid/%s\n' \
                "tg-ws-proxy-armv7-unknown-linux-musleabihf$variant.tar.gz" "$want"
        }
        find_release_asset release.json "$want" ''
    )"
    [[ "$got" == "https://example.invalid/$want" ]] || {
        printf 'FAIL: %s resolved to %s\n' "$want" "$got" >&2; exit 1;
    }
done

APK_ARGS=''
OPKG_ARGS=''
apk() { APK_ARGS="$*"; }
opkg() { OPKG_ARGS="$*"; }
LUCI_PACKAGE_FILE=/tmp/luci-package
PM=apk
install_luci_package
[[ "$APK_ARGS" == "--allow-untrusted --force-non-repository add $LUCI_PACKAGE_FILE" ]] || {
    printf 'FAIL: APK trust policy changed: %s\n' "$APK_ARGS" >&2; exit 1;
}
PM=opkg
install_luci_package
[[ "$OPKG_ARGS" == "install $LUCI_PACKAGE_FILE" ]] || {
    printf 'FAIL: IPK install uses unexpected options: %s\n' "$OPKG_ARGS" >&2; exit 1;
}

# ujail names its root-owned supervisor after the service. Verify the actual
# executable instead of relying on the order pidof returns its processes.
(
    pidof() { printf '11 22\n'; }
    readlink() {
        case "$1" in
            /proc/11/exe) printf '/sbin/ujail\n' ;;
            /proc/22/exe) printf '/usr/bin/tg-ws-proxy-rs\n' ;;
            *) return 1 ;;
        esac
    }
    [[ "$(proxy_process_pid)" == 22 ]] || {
        printf 'FAIL: installer selected the ujail supervisor instead of the proxy\n' >&2; exit 1
    }
)

INIT_ROLLBACK_MARKER="$tmp/rollback-marker"
: > "$INIT_ROLLBACK_MARKER"
PM=opkg
OPKG_ARGS=''
install_luci_package
[[ "$OPKG_ARGS" == "install --force-reinstall $LUCI_PACKAGE_FILE" ]] || {
    printf 'FAIL: IPK retry after rollback does not reinstall the service files\n' >&2; exit 1
}
(
    PM=apk
    apk() {
        if [[ "$*" == 'add --help' ]]; then printf '%s\n' --force-reinstall
        else printf '%s\n' "$*" >> "$tmp/apk-reinstall.log"; fi
    }
    install_luci_package
    grep -Fxq -- "--allow-untrusted --force-non-repository add --force-reinstall $LUCI_PACKAGE_FILE" \
        "$tmp/apk-reinstall.log" || {
        printf 'FAIL: APK retry after rollback does not force a reinstall\n' >&2; exit 1
    }
)
(
    PM=apk
    OLD_CONFIG=1
    apk() {
        if [[ "$*" == 'add --help' ]]; then printf 'apk add help\n'
        else printf '%s\n' "$*" >> "$tmp/apk-legacy.log"; fi
    }
    luci_is_installed() { return 0; }
    restore_path() { printf 'restore %s\n' "$1" >> "$tmp/apk-legacy.log"; }
    install_luci_package
    expected="$(printf 'del luci-app-tg-ws-proxy-rs\nrestore /etc/config/tg-ws-proxy-rs\n--allow-untrusted --force-non-repository add %s' "$LUCI_PACKAGE_FILE")"
    [[ "$(cat "$tmp/apk-legacy.log")" == "$expected" ]] || {
        printf 'FAIL: older APK retry did not preserve the UCI config\n' >&2; exit 1
    }
)
rm -f "$INIT_ROLLBACK_MARKER"

# A failed upgrade must restore every service file, even when the package
# manager still records the newer package or an older apk removed it on retry.
(
    fake_root="$tmp/openwrt-rollback"
    BACKUP_DIR="$tmp/openwrt-backup"
    INIT_ROLLBACK_MARKER="$tmp/openwrt-rollback-marker"
    OLD_LUCI_PACKAGE=1
    OLD_CONFIG=1
    files=(
        /usr/bin/tg-ws-proxy-rs
        /etc/config/tg-ws-proxy-rs
        /etc/init.d/tg-ws-proxy-rs
        /etc/capabilities/tg-ws-proxy-rs.json
        /etc/capabilities/tg-ws-proxy-rs-mark.json
        /etc/capabilities/tg-ws-proxy-rs-mark-bind.json
        /lib/upgrade/keep.d/luci-app-tg-ws-proxy-rs
        /usr/share/luci/menu.d/luci-app-tg-ws-proxy-rs.json
        /usr/share/rpcd/acl.d/luci-app-tg-ws-proxy-rs.json
        /usr/share/ucitrack/luci-app-tg-ws-proxy-rs.json
        /www/luci-static/resources/view/tg-ws-proxy-rs/settings.js
    )
    for file in "${files[@]}"; do
        mkdir -p "$fake_root$(dirname "$file")" "$BACKUP_DIR$(dirname "$file")"
        printf 'old %s\n' "$file" > "$BACKUP_DIR$file"
        printf 'new %s\n' "$file" > "$fake_root$file"
    done
    restore_path() {
        local source="$BACKUP_DIR$1" dest="$fake_root$1"
        rm -f "$dest"
        if [[ -e "$source" ]]; then mkdir -p "$(dirname "$dest")"; cp -p "$source" "$dest"; fi
    }
    service_control() { :; }
    restore_service_state() { :; }
    uci() { :; }
    rollback >/dev/null
    [[ -f "$INIT_ROLLBACK_MARKER" ]] || { printf 'FAIL: rollback did not mark the package for reinstall\n' >&2; exit 1; }
    for file in "${files[@]}"; do
        cmp -s "$BACKUP_DIR$file" "$fake_root$file" || {
            printf 'FAIL: rollback did not restore %s\n' "$file" >&2; exit 1
        }
    done
    rm -f "$BACKUP_DIR/etc/capabilities/tg-ws-proxy-rs.json" "$BACKUP_DIR/lib/upgrade/keep.d/luci-app-tg-ws-proxy-rs"
    rollback >/dev/null
    [[ ! -e "$fake_root/etc/capabilities/tg-ws-proxy-rs.json" ]] || {
        printf 'FAIL: rollback retained a capability profile absent from the previous install\n' >&2; exit 1
    }
    [[ ! -e "$fake_root/lib/upgrade/keep.d/luci-app-tg-ws-proxy-rs" ]] || {
        printf 'FAIL: rollback retained a new sysupgrade list\n' >&2; exit 1
    }
    OLD_LUCI_PACKAGE=0
    remove_luci_package() { rm -f "$fake_root/etc/config/tg-ws-proxy-rs"; }
    rollback >/dev/null
    cmp -s "$BACKUP_DIR/etc/config/tg-ws-proxy-rs" "$fake_root/etc/config/tg-ws-proxy-rs" || {
        printf 'FAIL: package removal lost the previous UCI config during rollback\n' >&2; exit 1
    }
)

PM=apk
APK_ARGS=''
remove_luci_package
[[ "$APK_ARGS" == "del luci-app-tg-ws-proxy-rs" ]] || {
    printf 'FAIL: APK removal does not target the -rs package: %s\n' "$APK_ARGS" >&2; exit 1;
}
PM=opkg
OPKG_ARGS=''
remove_luci_package
[[ "$OPKG_ARGS" == "remove luci-app-tg-ws-proxy-rs" ]] || {
    printf 'FAIL: IPK removal does not target the -rs package: %s\n' "$OPKG_ARGS" >&2; exit 1;
}

# The unsuffixed names belong to the upstream tg-ws-proxy package unless this
# project's own 2.2.3 integration package claims them.
: > "$tmp/pm.log"
apk() { printf '%s\n' "$*" >> "$tmp/pm.log"; }
opkg() { printf '%s\n' "$*" >> "$tmp/pm.log"; printf 'Status: install ok installed\n'; }
PM=apk
luci_is_installed
legacy_luci_is_installed
PM=opkg
luci_is_installed
legacy_luci_is_installed
grep -Fxq 'info -e luci-app-tg-ws-proxy-rs' "$tmp/pm.log" || {
    printf 'FAIL: APK does not probe the -rs package\n' >&2; exit 1;
}
grep -Fxq 'status luci-app-tg-ws-proxy' "$tmp/pm.log" || {
    printf 'FAIL: IPK does not probe the legacy package\n' >&2; exit 1;
}

LEGACY_INIT="$tmp/legacy-init"
# shellcheck disable=SC2016 # $1 belongs to the generated stub, not to this shell.
printf '#!/bin/sh\nprintf "%%s\\n" "$1" >> "%s/legacy-init.log"\n' "$tmp" > "$LEGACY_INIT"
chmod +x "$LEGACY_INIT"
LEGACY_PACKAGE=0
if legacy_service_control stop >/dev/null 2>&1; then
    printf 'FAIL: the legacy init script is driven without proof that it is ours\n' >&2
    exit 1
fi
[[ ! -e "$tmp/legacy-init.log" ]] || {
    printf 'FAIL: the legacy init script ran while LEGACY_PACKAGE was 0\n' >&2
    exit 1
}
LEGACY_PACKAGE=1
legacy_service_control stop
grep -Fxq stop "$tmp/legacy-init.log" || {
    printf 'FAIL: the legacy init script was not driven once it is proven ours\n' >&2
    exit 1
}

for owner_output in 'tg-ws-proxy - 0.9.2-r1' 'tg-ws-proxy'; do
    PM=opkg
    # shellcheck disable=SC2317
    opkg() { printf '%s\n' "$owner_output"; }
    legacy_path_is_foreign /etc/config/tg-ws-proxy || {
        printf 'FAIL: a foreign owner (%s) was not detected\n' "$owner_output" >&2
        exit 1
    }
done
for owner_output in 'luci-app-tg-ws-proxy - 2.2.3-r1' ''; do
    PM=opkg
    # shellcheck disable=SC2317
    opkg() { [[ -z "$owner_output" ]] || printf '%s\n' "$owner_output"; }
    if legacy_path_is_foreign /etc/config/tg-ws-proxy; then
        printf 'FAIL: our own 2.2.3 package (%s) was treated as foreign\n' "$owner_output" >&2
        exit 1
    fi
done

PM=apk
apk() { printf '/usr/bin/tg-ws-proxy is owned by tg-ws-proxy-0.9.2-r1\n'; }
[[ "$(package_owning_path /usr/bin/tg-ws-proxy)" == 'tg-ws-proxy-0.9.2-r1' ]] || {
    printf 'FAIL: APK file ownership is not detected\n' >&2; exit 1;
}
PM=opkg
opkg() { printf 'tg-ws-proxy - 0.9.2-r1\n'; }
[[ "$(package_owning_path /usr/bin/tg-ws-proxy)" == 'tg-ws-proxy' ]] || {
    printf 'FAIL: IPK file ownership is not detected\n' >&2; exit 1;
}
opkg() { :; }
[[ -z "$(package_owning_path /usr/bin/tg-ws-proxy)" ]] || {
    printf 'FAIL: an unowned path was reported as package-owned\n' >&2; exit 1;
}

printf 'binary archive\n' > "$tmp/archive"
printf 'luci package\n' > "$tmp/luci"
(
    cd "$tmp"
    sha256sum archive luci > SHA256SUMS
)
ARCHIVE_FILE="$tmp/archive"
LUCI_PACKAGE_FILE="$tmp/luci"
CHECKSUMS_FILE="$tmp/SHA256SUMS"
verify_assets >/dev/null

# Local assets must fail closed when no trusted checksum manifest is present.
CHECKSUMS_FILE=''
if (verify_assets) >/dev/null 2>&1; then
    printf 'FAIL: local assets without SHA256SUMS were accepted\n' >&2
    exit 1
fi
CHECKSUMS_FILE="$tmp/SHA256SUMS"

printf 'trusted payload\n' > "$tmp/digest-payload"
payload_digest="sha256:$(sha256sum "$tmp/digest-payload" | sed 's/[[:space:]].*//')"
verify_asset_digest "$tmp/digest-payload" "$payload_digest" "test payload"
if (verify_asset_digest "$tmp/digest-payload" "sha256:$(printf '%064d' 0)" "test payload") >/dev/null 2>&1; then
    printf 'FAIL: a mismatched GitHub asset digest was accepted\n' >&2
    exit 1
fi

backup_root="$tmp/backups"
mkdir -p "$backup_root"
for n in 1 2 3 4 5; do mkdir "$backup_root/install-20260810-00000$n"; done
prune_backups "$backup_root" 3
[[ "$(find "$backup_root" -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq 3 ]] || {
    printf 'FAIL: backup retention did not keep exactly three recovery points\n' >&2
    exit 1
}
for n in 3 4 5; do
    [[ -d "$backup_root/install-20260810-00000$n" ]] || {
        printf 'FAIL: backup retention removed a recent recovery point\n' >&2
        exit 1
    }
done

# ---- Entware -----------------------------------------------------------------
#
# The Entware path is the one that cannot be exercised end to end here: it
# installs into /opt, drives rc.unslung and binds a port. What is pinned below
# is the part the CI runner can decide -- which platform is detected, which
# architecture Entware reports, what the release URL is built from, and that the
# LuCI package stops being required the moment the platform is not OpenWrt.

entware_root="$tmp/entware"
mkdir -p "$entware_root/bin" "$entware_root/etc" "$entware_root/etc/init.d"
: > "$entware_root/etc/opkg.conf"
# shellcheck disable=SC2016 # The %s are printf's, expanded when the stub runs.
printf '#!/bin/sh\nprintf "%%s\\n" "arch all 100" "arch mipsel-3.4 150" "arch mipsel-3.4_kn 200"\n' \
	> "$entware_root/bin/opkg"
chmod +x "$entware_root/bin/opkg"

out="$(env -u TG_WS_PROXY_TEST_MODE TG_WS_PROXY_ROOT="$entware_root" "$INSTALLER" \
	--dry-run --archive "$tmp/core.tar.gz")"
[[ "$out" == *'platform=entware'* ]] || {
	printf 'FAIL: an Entware root was not detected as Entware\n' >&2
	exit 1
}
# The Keenetic feed declares mipsel-3.4_kn at a higher priority than mipsel-3.4,
# and that is the name the box was installed from.
[[ "$out" == *'architecture=mipsel-3.4_kn'* && "$out" == *'target=mipsel-unknown-linux-musl'* ]] || {
	printf 'FAIL: Entware architecture resolution is wrong: %s\n' "$out" >&2
	exit 1
}
printf '%s\n' "$out" | grep -qx 'luci_package=' || {
	printf 'FAIL: the Entware dry-run is not the binary-only asset set: %s\n' "$out" >&2
	exit 1
}

# The release API is what needs jsonfilter, and Entware has none, so a beta has
# to name its tag.
if env -u TG_WS_PROXY_TEST_MODE TG_WS_PROXY_ROOT="$entware_root" "$INSTALLER" \
	--dry-run --channel beta --archive "$tmp/core.tar.gz" >"$tmp/entware-beta.log" 2>&1; then
	printf 'FAIL: a beta release was accepted on Entware without --tag\n' >&2
	exit 1
fi
grep -q -- '--tag' "$tmp/entware-beta.log" || {
	printf 'FAIL: the Entware beta refusal does not name --tag\n' >&2
	exit 1
}

for mapping in \
	mipsel:mipsel-unknown-linux-musl \
	mipsel-3.4:mipsel-unknown-linux-musl \
	mipsel-3.4_kn:mipsel-unknown-linux-musl \
	mipsel-3x:mipsel-unknown-linux-musl \
	mips-3.4:mips-unknown-linux-musl \
	mips-3x:mips-unknown-linux-musl \
	aarch64-3.10:aarch64-unknown-linux-musl \
	armv7-3.2:armv7-unknown-linux-musleabihf \
	armv7-2.6:armv7-unknown-linux-musleabihf \
	x64-3.2:x86_64-unknown-linux-musl; do
	arch="${mapping%%:*}"
	target="${mapping#*:}"
	[[ "$(entware_binary_target "$arch")" == "$target" ]] || {
		printf 'FAIL: %s did not map to %s\n' "$arch" "$target" >&2
		exit 1
	}
done
# A name with no release target is refused rather than installed and crashed:
# ARMv5, the 32-bit x86 feed, and x86_64-3.2 (Entware calls that arch x64-3.2).
# The ARMv7 feeds are soft-float builds reporting armv7-*, which map to
# musleabihf: a core without VFP is caught by the run check, not by the name.
for arch in armv5-3.2 x86-2.6 x86_64-3.2; do
	if entware_binary_target "$arch" >/dev/null 2>&1; then
		printf 'FAIL: unsupported Entware target %s was accepted\n' "$arch" >&2
		exit 1
	fi
done

# The archive comes from wherever GH_MIRROR says; the manifest it is checked
# against comes from the release itself, through the downloader that has no
# mirror branch at all.
TMP_DIR="$tmp/downloads"
mkdir -p "$TMP_DIR"
PLATFORM=entware
USE_UPX=0
TARGET=mipsel-unknown-linux-musl
TAG=''
backup_log="$tmp/downloads.log"
: > "$backup_log"
# shellcheck disable=SC2317 # Stubs for the downloaders, consumed by the sourced installer.
dl() { printf 'mirror-eligible %s\n' "$1" >> "$backup_log"; : > "$2"; }
# shellcheck disable=SC2317
dl_url() { printf 'github-only %s\n' "$1" >> "$backup_log"; : > "$2"; }
resolve_entware_assets
grep -Fxq 'mirror-eligible https://github.com/Dmitry-akva/tg-ws-proxy-rs/releases/latest/download/tg-ws-proxy-mipsel-unknown-linux-musl.tar.gz' "$backup_log" || {
	printf 'FAIL: the latest release URL is wrong: %s\n' "$(cat "$backup_log")" >&2
	exit 1
}
grep -Fxq 'github-only https://github.com/Dmitry-akva/tg-ws-proxy-rs/releases/latest/download/SHA256SUMS' "$backup_log" || {
	printf 'FAIL: the manifest is not fetched from the release itself: %s\n' "$(cat "$backup_log")" >&2
	exit 1
}

: > "$backup_log"
TAG=v2.4.2-beta.1
resolve_entware_assets
grep -Fxq 'mirror-eligible https://github.com/Dmitry-akva/tg-ws-proxy-rs/releases/download/v2.4.2-beta.1/tg-ws-proxy-mipsel-unknown-linux-musl.tar.gz' "$backup_log" || {
	printf 'FAIL: --tag does not address the tagged release: %s\n' "$(cat "$backup_log")" >&2
	exit 1
}
TAG=''

# The binary alone is the whole asset set, so a checksum manifest has to verify
# without a LuCI package beside it.
ARCHIVE_FILE="$tmp/archive"
LUCI_PACKAGE_FILE=''
CHECKSUMS_FILE="$tmp/SHA256SUMS"
verify_assets >/dev/null

# An upgrade keeps the port the box was told to listen on, and a fresh install
# gets the default.
ENTWARE_CONF_DIR="$tmp/entware-etc"
mkdir -p "$ENTWARE_CONF_DIR"
[[ "$(entware_configured_port)" == 1443 ]] || {
	printf 'FAIL: a missing config did not default to port 1443\n' >&2
	exit 1
}
printf 'HOST="0.0.0.0"\nPORT="2443"\n' > "$ENTWARE_CONF_DIR/config.conf"
[[ "$(entware_configured_port)" == 2443 ]] || {
	printf 'FAIL: an installed port was not preserved across an upgrade\n' >&2
	exit 1
}

# A link address the LAN can actually dial is written into the config rather
# than left to the binary's own detection, which reports a tunnel address on a
# router with one.
mkdir -p "$tmp/fakebin"
printf '#!/bin/sh\nprintf "    inet 192.0.2.1/24 brd 192.0.2.255 scope global br0\\n"\n' > "$tmp/fakebin/ip"
chmod +x "$tmp/fakebin/ip"
PATH="$tmp/fakebin:$PATH"
[[ "$(entware_lan_ip)" == 192.0.2.1 ]] || {
	printf 'FAIL: the bridge address was not read back\n' >&2
	exit 1
}

# The generated init script has to be valid shell with every placeholder
# substituted: it is sourced by rc.unslung at boot, and a syntax error there is
# a proxy that never starts.
ENTWARE_ROOT="$entware_root"
ENTWARE_INIT="$entware_root/etc/init.d/S99tg-ws-proxy-rs"
write_entware_init
[[ -x "$ENTWARE_INIT" ]] || {
	printf 'FAIL: the generated init script is not executable, which is what rc.unslung scans for\n' >&2
	exit 1
}
if grep -q '@ROOT@' "$ENTWARE_INIT"; then
	printf 'FAIL: the init script kept an unsubstituted placeholder\n' >&2
	exit 1
fi
bash -n "$ENTWARE_INIT" || {
	printf 'FAIL: the generated init script does not parse\n' >&2
	exit 1
}
# rc.unslung runs it with BusyBox sh, not bash, so it is checked as sh.
command -v shellcheck >/dev/null 2>&1 || {
	printf 'FAIL: shellcheck is required to check the generated init script\n' >&2
	exit 1
}
shellcheck -s sh "$ENTWARE_INIT" || {
	printf 'FAIL: shellcheck reported issues in the generated init script\n' >&2
	exit 1
}
grep -Fq "PROG=$entware_root/bin/tg-ws-proxy-rs" "$ENTWARE_INIT" || {
	printf 'FAIL: the init script does not point at the installed binary\n' >&2
	exit 1
}

# A rollback restores the state the box was in, and for an upgrade that state
# includes a running service: an install that fails must not leave the router
# with no proxy at all. The two halves are checked separately because the
# platform makes them separate -- the files come back from the backup, the
# process comes back only if it was there before.
rt="$tmp/rollback"
mkdir -p "$rt/bin" "$rt/etc/init.d" "$rt/etc/tg-ws-proxy-rs"
ENTWARE_BIN="$rt/bin/tg-ws-proxy-rs"
ENTWARE_INIT="$rt/etc/init.d/S99tg-ws-proxy-rs"
ENTWARE_CONF_DIR="$rt/etc/tg-ws-proxy-rs"
ENTWARE_LOGFILE="$rt/var/log/tg-ws-proxy-rs.log"
BACKUP_DIR="$tmp/rollback-backup"
mkdir -p "$BACKUP_DIR$rt/bin" "$BACKUP_DIR$rt/etc/init.d" "$BACKUP_DIR$rt/etc/tg-ws-proxy-rs"
printf 'old binary\n' > "$BACKUP_DIR$ENTWARE_BIN"
printf 'old init\n' > "$BACKUP_DIR$ENTWARE_INIT"
printf 'old config\n' > "$BACKUP_DIR$ENTWARE_CONF_DIR/config.conf"
printf 'old secret\n' > "$BACKUP_DIR$ENTWARE_CONF_DIR/secret.conf"
printf 'new binary\n' > "$ENTWARE_BIN"
printf 'new init\n' > "$ENTWARE_INIT"
printf 'new config\n' > "$ENTWARE_CONF_DIR/config.conf"
LEGACY_ENTWARE_DISABLED=0
# shellcheck disable=SC2317 # Stubs for the service controls, consumed by the sourced installer.
entware_service_control() { printf '%s\n' "$1" >> "$tmp/rollback-control.log"; }

: > "$tmp/rollback-control.log"
ENTWARE_WAS_RUNNING=1
# shellcheck disable=SC2218 # rollback_entware comes from the sourced installer; the stub further down is for the last case.
rollback_entware >/dev/null 2>&1
[[ "$(cat "$ENTWARE_BIN")" == 'old binary' ]] || {
	printf 'FAIL: the rollback did not restore the binary\n' >&2
	exit 1
}
[[ "$(cat "$ENTWARE_INIT")" == 'old init' ]] || {
	printf 'FAIL: the rollback did not restore the init script\n' >&2
	exit 1
}
[[ "$(cat "$ENTWARE_CONF_DIR/config.conf")" == 'old config' ]] || {
	printf 'FAIL: the rollback did not restore the config\n' >&2
	exit 1
}
grep -Fxq stop "$tmp/rollback-control.log" || {
	printf 'FAIL: the rollback did not stop the service before restoring it\n' >&2
	exit 1
}
grep -Fxq start "$tmp/rollback-control.log" || {
	printf 'FAIL: the rollback left a service that was running before it down\n' >&2
	exit 1
}

# A install that failed from nothing restores nothing running.
: > "$tmp/rollback-control.log"
ENTWARE_WAS_RUNNING=0
# shellcheck disable=SC2218 # as above: the sourced installer defines it.
rollback_entware >/dev/null 2>&1
if grep -Fxq start "$tmp/rollback-control.log"; then
	printf 'FAIL: the rollback started a service that was not running before\n' >&2
	exit 1
fi

# A start that fails has to say why. The install no longer pre-checks the port
# -- the listener can be this build's own previous instance, or one whose bind
# would not have collided at all -- so the reason comes from the binary's own
# startup line: stderr goes to the log file, and the failure path prints its
# tail. The init script is generated and run for real here.
nr="$tmp/not-ready"
mkdir -p "$nr/bin" "$nr/etc/init.d" "$nr/etc/tg-ws-proxy-rs" "$nr/var/log"
ENTWARE_ROOT="$nr"
ENTWARE_BIN="$nr/bin/tg-ws-proxy-rs"
ENTWARE_INIT="$nr/etc/init.d/S99tg-ws-proxy-rs"
ENTWARE_CONF_DIR="$nr/etc/tg-ws-proxy-rs"
ENTWARE_LOGFILE="$nr/var/log/tg-ws-proxy-rs.log"
printf 'HOST="0.0.0.0"\nPORT="2443"\n' > "$ENTWARE_CONF_DIR/config.conf"
printf 'SECRET=deadbeefdeadbeefdeadbeefdeadbeef\n' > "$ENTWARE_CONF_DIR/secret.conf"
write_entware_init
# A binary that fails the way the proxy does on a lost bind: one line on stderr,
# non-zero exit, nothing listening.
printf '#!/bin/sh\nprintf "%%s\\n" "cannot bind 0.0.0.0:2443: Address in use" >&2\nexit 1\n' > "$ENTWARE_BIN"
chmod +x "$ENTWARE_BIN"
# netstat and pidof are stubbed so the case does not depend on what the runner
# happens to be listening on, or on a process that shares the proxy's name. The
# pidof stub answers the start() sequence exactly: nothing running at the
# already-running check, a live process on the first poll (so the loop sleeps and
# the stub binary gets its moment to write to stderr), and nothing after that.
# That is what makes this deterministic instead of a race.
mkdir -p "$tmp/fakebin-notready"
printf '#!/bin/sh\nexit 1\n' > "$tmp/fakebin-notready/netstat"
# shellcheck disable=SC2016 # The stub is single-quoted on purpose: its $ expand on the router, not here.
printf '#!/bin/sh\nn=$(cat "%s/pidof-calls" 2>/dev/null || printf 0)\nn=$((n + 1))\nprintf "%%s\\n" "$n" > "%s/pidof-calls"\n[ "$n" = 2 ] && { printf "4242\\n"; exit 0; }\nexit 1\n' \
    "$tmp" "$tmp" > "$tmp/fakebin-notready/pidof"
chmod +x "$tmp/fakebin-notready/netstat" "$tmp/fakebin-notready/pidof"
PATH="$tmp/fakebin-notready:$PATH"
# The generated init script sets its own PATH -- @ROOT@/bin first -- so the stubs
# the script itself runs have to be in there too. The fakebin dir above serves
# the test shell, this copy serves the script; without it start() runs the host's
# pidof and netstat and this test only passes when the stub binary happens to win
# the write race.
cp "$tmp/fakebin-notready/netstat" "$tmp/fakebin-notready/pidof" "$nr/bin/"
: > "$ENTWARE_LOGFILE"
if out="$("$ENTWARE_INIT" start 2>&1)"; then
    printf 'FAIL: the init script reported a failing binary as started\n' >&2
    exit 1
fi
# The stub is the only source of that file, so this says the script went through
# it -- and therefore that the sequence above, not the host's own tools, decided
# the timing.
[[ -f "$tmp/pidof-calls" ]] || {
    printf 'FAIL: the init script never used the pidof stub, so its timing is untested\n' >&2
    exit 1
}
grep -Fq 'cannot bind 0.0.0.0:2443: Address in use' "$ENTWARE_LOGFILE" || {
    printf 'FAIL: the binary stderr never reached the log file\n' >&2
    exit 1
}
[[ "$out" == *'cannot bind 0.0.0.0:2443: Address in use'* ]] || {
    printf 'FAIL: the failed start did not print the log tail: %s\n' "$out" >&2
    exit 1
}

# The readiness wait must stop polling once the process is gone -- that polling
# is the silent quarter of a minute being removed -- and must still accept a
# listener that comes up.
started=$SECONDS
if entware_wait_ready 2443; then
    printf 'FAIL: the readiness wait accepted a port with no listener\n' >&2
    exit 1
fi
(( SECONDS - started < 5 )) || {
    printf 'FAIL: the readiness wait polled for %ss with no process to wait for\n' "$((SECONDS - started))" >&2
    exit 1
}
printf '#!/bin/sh\nprintf "%%s\\n" "tcp 0 0 0.0.0.0:2443 0.0.0.0:* LISTEN 4242/tg-ws-proxy"\n' > "$tmp/fakebin-notready/netstat"
printf '#!/bin/sh\nprintf "4242\\n"\n' > "$tmp/fakebin-notready/pidof"
chmod +x "$tmp/fakebin-notready/netstat" "$tmp/fakebin-notready/pidof"
entware_wait_ready 2443 || {
    printf 'FAIL: a listener that is up was not accepted\n' >&2
    exit 1
}

# And the same reason has to survive the installer: it prints the tail before
# the rollback, because the rollback restarts the previous service, whose start()
# rotates the log the reason is in. These stubs come last: they replace the
# sourced functions for the rest of this file.
printf 'cannot bind 0.0.0.0:2443: Address in use\n' > "$ENTWARE_LOGFILE"
entware_wait_ready() { return 1; }
rollback_entware() { mv -f "$ENTWARE_LOGFILE" "$ENTWARE_LOGFILE.1"; }
if out="$(entware_fail_not_ready 2>&1)"; then
    printf 'FAIL: a service that never became ready was reported as started\n' >&2
    exit 1
fi
[[ "$out" == *'cannot bind 0.0.0.0:2443: Address in use'* ]] || {
    printf 'FAIL: the not-ready message lost the log tail to the rollback: %s\n' "$out" >&2
    exit 1
}
[[ -f "$ENTWARE_LOGFILE.1" ]] || {
    printf 'FAIL: the rollback stub did not rotate the log, so the ordering is untested\n' >&2
    exit 1
}

# A proxy started from an SSH session must outlive the session (#164). The
# binary here hangs up on itself, which is what closing that session does to
# it, and only leaves its marker if it is still alive afterwards.
hup="$tmp/sighup"
mkdir -p "$hup/bin" "$hup/etc/init.d" "$hup/etc/tg-ws-proxy-rs" "$hup/var/log"
ENTWARE_ROOT="$hup"
ENTWARE_INIT="$hup/etc/init.d/S99tg-ws-proxy-rs"
ENTWARE_CONF_DIR="$hup/etc/tg-ws-proxy-rs"
printf 'PORT="2443"\n' > "$ENTWARE_CONF_DIR/config.conf"
printf 'SECRET=deadbeefdeadbeefdeadbeefdeadbeef\n' > "$ENTWARE_CONF_DIR/secret.conf"
write_entware_init
# shellcheck disable=SC2016 # The $$ belongs to the stub binary.
printf '#!/bin/sh\nkill -HUP $$\n: > "%s/survived"\n' "$hup" > "$hup/bin/tg-ws-proxy-rs"
# Nothing ever looks started, so start() gives up at once instead of polling.
printf '#!/bin/sh\nexit 1\n' > "$hup/bin/pidof"
printf '#!/bin/sh\nexit 1\n' > "$hup/bin/netstat"
chmod +x "$hup/bin/tg-ws-proxy-rs" "$hup/bin/pidof" "$hup/bin/netstat"
"$ENTWARE_INIT" start >/dev/null 2>&1 || true
for _ in 1 2 3 4 5 6 7 8 9 10; do
	[[ -f "$hup/survived" ]] && break
	sleep 0.2
done
[[ -f "$hup/survived" ]] || {
	printf 'FAIL: the proxy started by the init script dies on SIGHUP\n' >&2
	exit 1
}

printf 'PASS: installer contract\n'
