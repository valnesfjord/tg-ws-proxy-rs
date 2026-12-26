#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INIT="$ROOT/openwrt/luci-app/root/etc/init.d/tg-ws-proxy-rs"
[[ -f "$INIT" ]] || { printf 'FAIL: missing packaged init script\n' >&2; exit 1; }

declare -A CFG=()
declare -A LISTS=()
declare -a EVENTS=()
declare -a ENVS=()
TEST_UID=32768
TEST_GID=32768
TEST_GROUP_GID=32768
TEST_GROUPS=32768
TEST_BIND_CAP_AVAILABLE=1

id() {
    [[ "${2-}" == tg-ws-proxy-rs ]] || return 1
    case "$1" in
        -u) [[ -n "$TEST_UID" ]] && printf '%s\n' "$TEST_UID" ;;
        -g) [[ -n "$TEST_GID" ]] && printf '%s\n' "$TEST_GID" ;;
        -G) [[ -n "$TEST_GROUPS" ]] && printf '%s\n' "$TEST_GROUPS" ;;
        *) return 1 ;;
    esac
}
awk() {
    if [[ "${*: -1}" == /etc/group ]]; then
        printf '%s\n' "$TEST_GROUP_GID"
    else
        command awk "$@"
    fi
}

config_load() { EVENTS+=("config_load:$1"); }
config_get() {
    local __out="$1" section="$2" option="$3" default="${4-}"
    local __value="${CFG[$section.$option]-$default}"
    printf -v "$__out" '%s' "$__value"
}
config_get_bool() {
    local __out="$1" section="$2" option="$3" default="${4-0}" __value
    __value="${CFG[$section.$option]-$default}"
    case "$__value" in 1|true|yes|on|enabled) __value=1;; *) __value=0;; esac
    printf -v "$__out" '%s' "$__value"
}
config_list_foreach() {
    local section="$1" option="$2" callback="$3" value
    [[ -v LISTS[$section.$option] ]] || return 0
    while IFS= read -r value; do
        "$callback" "$value"
    done <<< "${LISTS[$section.$option]}"
}
procd_open_instance() { EVENTS+=("open:${1-}"); }
procd_set_param() {
    local kind="$1"; shift
    EVENTS+=("set:$kind:$*")
    if [[ "$kind" == env ]]; then ENVS+=("$@"); fi
}
procd_append_param() {
    local kind="$1"; shift
    EVENTS+=("append:$kind:$*")
    if [[ "$kind" == env ]]; then ENVS+=("$@"); fi
}
procd_close_instance() { EVENTS+=("close"); }
procd_add_jail() { EVENTS+=("jail:$*"); }
procd_add_reload_trigger() { EVENTS+=("trigger:$1"); }
uci() {
    local key
    EVENTS+=("uci:$*")
    if [[ "${1-}" == -q && "${2-}" == get ]]; then
        key="${3#tg-ws-proxy-rs.}"
        [[ -v "CFG[$key]" ]]
        return
    fi
}
logger() { EVENTS+=("logger:$*"); }

# shellcheck source=/dev/null
source "$INIT"

# An upgraded BusyBox can take over /sbin/ip while ip-full is still installed.
# shellcheck disable=SC2218,SC2317,SC2329 # The sourced prepare_transparent calls these stubs before we replace it.
(
    [[ "$IP_FULL" == /usr/libexec/ip-full ]]
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    TRANSPARENT_STATE="$tmp/state"
    IP_FULL="$tmp/ip-full"
    nft() { :; }
    chown() { :; }
    ip() { return 1; }
    cat > "$IP_FULL" <<'SH'
#!/bin/sh
[ "$*" = "-j -N -4 rule show" ] || exit 1
echo '[]'
SH
    chmod +x "$IP_FULL"
    prepare_transparent
    [[ -d "$TRANSPARENT_STATE" ]]
    mv "$IP_FULL" "$tmp/disabled"
    if prepare_transparent; then
        printf 'FAIL: accepted BusyBox ip without ip-full\n' >&2
        exit 1
    fi
    ip() { [[ "$*" == "-j -N -4 rule show" ]]; }
    prepare_transparent
)

capabilities_available() { [[ "$TEST_BIND_CAP_AVAILABLE" == 1 ]]; }
prepare_transparent() { EVENTS+=("prepare:transparent"); }

has_event() {
    local expected="$1" item
    for item in "${EVENTS[@]-}"; do [[ "$item" == "$expected" ]] && return 0; done
    return 1
}
has_env() {
    local expected="$1" item
    for item in "${ENVS[@]-}"; do [[ "$item" == "$expected" ]] && return 0; done
    return 1
}

# Disabled by default: loading config is allowed, but procd must not be opened.
CFG[main.enabled]=0
start_service
if has_event 'open:tg-ws-proxy-rs.main'; then
    printf 'FAIL: disabled service opened a procd instance\n' >&2
    exit 1
fi

EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.host]=0.0.0.0
CFG[main.port]=3443
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.link_ip]=proxy.example.test
CFG[main.listen_faketls_domain]=www.google.com
CFG[main.outbound_proxy]=socks5h://127.0.0.1:5330
CFG[main.log_level]=trace
CFG[main.cf_priority]=1
CFG[main.pool_auto_renew]=1
LISTS[main.dc_ip]=$'2:149.154.167.220\n4:149.154.167.220'
LISTS[main.cf_domain]=$'one.example\ntwo.example'
LISTS[main.cf_worker_domain]=$'worker-one.example\nworker-two.example'
start_service
has_event 'open:tg-ws-proxy-rs.main' || { printf 'FAIL: enabled service did not open procd\n' >&2; exit 1; }
has_event 'set:command:/usr/bin/tg-ws-proxy-rs' || { printf 'FAIL: wrong procd command\n' >&2; exit 1; }
has_event 'set:user:tg-ws-proxy-rs' || { printf 'FAIL: service user is not configured\n' >&2; exit 1; }
has_event 'set:group:tg-ws-proxy-rs' || { printf 'FAIL: service group is not configured\n' >&2; exit 1; }
if has_event 'jail:tg-ws-proxy-rs requirejail'; then
    printf 'FAIL: an unprivileged port was given the bind capability\n' >&2; exit 1
fi
for expected in \
    'TG_HOST=0.0.0.0' \
    'TG_PORT=3443' \
    'TG_SECRET=0123456789abcdef0123456789abcdef' \
    'TG_LINK_IP=proxy.example.test' \
    'TG_LISTEN_FAKETLS_DOMAIN=www.google.com' \
    'TG_OUTBOUND_PROXY=socks5h://127.0.0.1:5330' \
    'TG_IP_PREFERENCE=ipv4' \
    'TG_IPV6_ENABLED=true' \
    'TG_CF_WORKER_DOMAIN=worker-one.example,worker-two.example' \
    'RUST_LOG=warn,tg_ws_proxy=trace,tg_ws_proxy_rs=trace' \
    'TG_CF_PRIORITY=true' \
    'TG_POOL_AUTO_RENEW=true' \
    'TG_CF_DOMAIN=one.example,two.example'; do
    has_env "$expected" || { printf 'FAIL: missing env %s\n' "$expected" >&2; exit 1; }
done

for legacy_env in TG_LOG_FILE TG_VERBOSE TG_QUIET; do
    for item in "${ENVS[@]}"; do
        [[ "$item" != "$legacy_env="* ]] || { printf 'FAIL: legacy env %s is still passed\n' "$legacy_env" >&2; exit 1; }
    done
done
has_event 'append:command:--dc-ip 2:149.154.167.220' || { printf 'FAIL: missing DC2 command argument\n' >&2; exit 1; }
has_event 'append:command:--dc-ip 4:149.154.167.220' || { printf 'FAIL: missing DC4 command argument\n' >&2; exit 1; }

# IP-family settings are propagated and can be hard-disabled independently.
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.ip_preference]=ipv6
CFG[main.ipv6_enabled]=0
start_service
has_env 'TG_IP_PREFERENCE=ipv6' || { printf 'FAIL: IPv6 preference was not propagated\n' >&2; exit 1; }
has_env 'TG_IPV6_ENABLED=false' || { printf 'FAIL: strict IPv6 disable was not propagated\n' >&2; exit 1; }


# A scalar cf_worker_domain from an earlier local package remains accepted.
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.cf_worker_domain]=legacy-worker.example
start_service
has_env 'TG_CF_WORKER_DOMAIN=legacy-worker.example' || {
    printf 'FAIL: legacy scalar Worker domain was not preserved\n' >&2
    exit 1
}

# Legacy quiet/verbose remains readable, but normal service start must not mutate UCI.
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.verbose]=1
start_service
has_env 'RUST_LOG=warn,tg_ws_proxy=debug,tg_ws_proxy_rs=debug' || { printf 'FAIL: legacy verbose=1 did not map to app-only debug\n' >&2; exit 1; }
for item in "${EVENTS[@]}"; do
    [[ "$item" != uci:-q\ set* && "$item" != uci:-q\ delete* && "$item" != 'uci:-q commit'* ]] || {
        printf 'FAIL: start_service mutates UCI: %s\n' "$item" >&2; exit 1;
    }
done

EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.verbose]=1
CFG[main.quiet]=1
start_service
has_env 'RUST_LOG=off' || { printf 'FAIL: legacy quiet=1 did not take precedence as off\n' >&2; exit 1; }

# A missing secret is an installation error, not a reason to mutate UCI on start.
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.host]=127.0.0.1
CFG[main.port]=1443
start_service || true
if has_event 'open:tg-ws-proxy-rs.main'; then
    printf 'FAIL: missing secret still started the service\n' >&2; exit 1
fi
has_event 'logger:-t tg-ws-proxy-rs proxy secret is missing; rerun install.sh or set tg-ws-proxy-rs.main.secret' || {
    printf 'FAIL: missing secret error was not logged\n' >&2; exit 1;
}

EVENTS=()
service_triggers
has_event 'trigger:tg-ws-proxy-rs' || { printf 'FAIL: reload trigger missing\n' >&2; exit 1; }

# procd ignores unknown users, so never open an instance for a missing, root,
# or mismatched account/group.
for identity in '::' '0:32768:32768' '32768:0:0' '32768:32768:' '32768:32768:32769'; do
    IFS=: read -r TEST_UID TEST_GID TEST_GROUP_GID <<< "$identity"
    EVENTS=(); ENVS=(); CFG=(); LISTS=()
    CFG[main.enabled]=1
    CFG[main.secret]=0123456789abcdef0123456789abcdef
    if start_service; then
        printf 'FAIL: invalid service account %s was accepted\n' "$identity" >&2; exit 1
    fi
    if has_event 'open:tg-ws-proxy-rs.main'; then
        printf 'FAIL: invalid service account %s opened procd\n' "$identity" >&2; exit 1
    fi
done
TEST_UID=32768; TEST_GID=32768; TEST_GROUP_GID=32768
TEST_GROUPS='32768 0'
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
if start_service; then
    printf 'FAIL: service account in the root group was accepted\n' >&2; exit 1
fi
TEST_GROUPS=32768

EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.port]=443
start_service
for expected in 'jail:tg-ws-proxy-rs requirejail' \
    'set:capabilities:/etc/capabilities/tg-ws-proxy-rs.json' 'set:no_new_privs:1'; do
    has_event "$expected" || { printf 'FAIL: port 443 is missing %s\n' "$expected" >&2; exit 1; }
done

# SOCKS can also need the capability, but a disabled listener must not.
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.socks_port]=443
start_service
if has_event 'jail:tg-ws-proxy-rs requirejail'; then
    printf 'FAIL: disabled SOCKS port added the bind capability\n' >&2; exit 1
fi
EVENTS=(); ENVS=()
CFG[main.socks_enabled]=1
start_service
has_event 'jail:tg-ws-proxy-rs requirejail' || { printf 'FAIL: SOCKS port 443 lacks bind capability\n' >&2; exit 1; }

TEST_BIND_CAP_AVAILABLE=0
EVENTS=(); ENVS=()
if start_service; then
    printf 'FAIL: privileged port started without the capability helper\n' >&2; exit 1
fi
if has_event 'open:tg-ws-proxy-rs.main'; then
    printf 'FAIL: unavailable capability helper opened procd\n' >&2; exit 1
fi
TEST_BIND_CAP_AVAILABLE=1

# Disabled SOCKS must not pick up stale addresses/mappings from UCI.
EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.secret]=0123456789abcdef0123456789abcdef
CFG[main.socks_host]=not-an-ip
LISTS[main.socks_dc]='invalid'
start_service
has_env 'TG_SOCKS_ENABLED=false' || { printf 'FAIL: SOCKS not disabled by default\n' >&2; exit 1; }
has_env 'TG_POOL_AUTO_RENEW=false' || { printf 'FAIL: pool auto-renewal not off by default\n' >&2; exit 1; }
if has_env 'TG_SOCKS_HOST=not-an-ip' || has_env 'TG_SOCKS_DC=invalid'; then
    printf 'FAIL: disabled SOCKS passed stale configuration\n' >&2; exit 1
fi

EVENTS=(); ENVS=()
CFG[main.socks_enabled]=1
CFG[main.socks_host]=127.0.0.1
CFG[main.socks_port]=1081
LISTS[main.socks_dc]=$'-2:149.154.167.222\n4:149.154.167.91'
start_service
for expected in 'TG_SOCKS_ENABLED=true' 'TG_SOCKS_HOST=127.0.0.1' 'TG_SOCKS_PORT=1081' \
    'TG_SOCKS_DC=-2:149.154.167.222,4:149.154.167.91'; do
    has_env "$expected" || { printf 'FAIL: missing SOCKS env %s\n' "$expected" >&2; exit 1; }
done

TEST_BIND_CAP_AVAILABLE=1
for port in 1443 443; do
    for mark in 0 04294967295 0x0 0X00FFFFFFFF 256; do
        EVENTS=(); ENVS=()
        CFG[main.socks_enabled]=0
        CFG[main.port]="$port"
        CFG[main.outbound_mark]="$mark"
        start_service
        profile=mark
        [[ "$port" == 443 ]] && profile='mark-bind'
        has_env "TG_OUTBOUND_MARK=$mark" || { printf 'FAIL: missing mark env\n' >&2; exit 1; }
        has_event "set:capabilities:/etc/capabilities/tg-ws-proxy-rs-$profile.json" || {
            printf 'FAIL: wrong capabilities for %s on port %s\n' "$mark" "$port" >&2; exit 1
        }
    done
done
for mark in '+1' '0x+1' '-1' '4294967296' '0X100000000' '0x' '1e3' '1 ' 'invalid'; do
    EVENTS=()
    CFG[main.outbound_mark]="$mark"
    if start_service || has_event 'open:tg-ws-proxy-rs.main'; then
        printf 'FAIL: service accepted invalid mark %s\n' "$mark" >&2; exit 1
    fi
done
TEST_BIND_CAP_AVAILABLE=0
CFG[main.outbound_mark]=0x100
CFG[main.port]=1443
if start_service || has_event 'open:tg-ws-proxy-rs.main'; then
    printf 'FAIL: service marked traffic without capability profile\n' >&2; exit 1
fi

EVENTS=(); ENVS=(); CFG=(); LISTS=()
CFG[main.enabled]=1
CFG[main.transparent]=1
CFG[main.transparent_mark]=0x04000000
CFG[main.socks_enabled]=1
CFG[main.listen_faketls_domain]=example.org
LISTS[main.transparent_interface]=$'br-lan\nbr-guest'
LISTS[main.transparent_allow_mark]=$'\n0x100\n\n0x200\n0x40000100\n'
LISTS[main.socks_dc]='-2:149.154.167.222'
TEST_UID=32768 TEST_GID=32768 TEST_GROUP_GID=32768 TEST_GROUPS=32768 TEST_BIND_CAP_AVAILABLE=1
start_service
has_event 'prepare:transparent'
has_event 'set:capabilities:/etc/capabilities/tg-ws-proxy-rs-transparent.json'
has_env 'TG_TRANSPARENT=true'
has_env 'PATH=/usr/sbin:/usr/bin:/sbin:/bin'
has_env 'TG_TRANSPARENT_INTERFACE=br-lan,br-guest'
has_env 'TG_TRANSPARENT_MARK=0x04000000'
has_env 'TG_TRANSPARENT_ALLOW_MARK=0x100,0x200,0x40000100'
has_env 'TG_SOCKS_DC=-2:149.154.167.222'
if has_env 'TG_SOCKS_ENABLED=true' || has_env 'TG_LISTEN_FAKETLS_DOMAIN=example.org'; then
    printf 'FAIL: transparent service enabled a second listener\n' >&2
    exit 1
fi

EVENTS=(); ENVS=()
LISTS[main.transparent_allow_mark]=$'\n'
# OpenWrt also exposes list entries as a space-separated scalar.
CFG[main.transparent_allow_mark]=' '
CFG[main.transparent_port]=443
CFG[main.port]=1443
CFG[main.secret]=00112233445566778899aabbccddeeff
start_service
has_event 'set:capabilities:/etc/capabilities/tg-ws-proxy-rs-transparent-bind.json'
has_env 'TG_TRANSPARENT_PORT=443'
has_env 'TG_PORT=1443'
has_env 'TG_SECRET=00112233445566778899aabbccddeeff'
has_env 'TG_LISTEN_FAKETLS_DOMAIN=example.org'
if [[ " ${ENVS[*]} " == *' TG_TRANSPARENT_ALLOW_MARK='* ]]; then
    echo 'FAIL: empty mark list was passed to the proxy' >&2
    exit 1
fi
if has_env 'TG_TRANSPARENT=true'; then
    echo 'FAIL: separate interception port selected standalone mode' >&2
    exit 1
fi

for transport in unset tls http_fallback http; do
    EVENTS=(); ENVS=()
    if [[ "$transport" == unset ]]; then unset 'CFG[main.cf_transport]'; else CFG[main.cf_transport]=$transport; fi
    start_service
    has_event 'open:tg-ws-proxy-rs.main'
    # clap treats even an explicit false as present for conflicting flags.
    flags=()
    for item in "${ENVS[@]}"; do
        case "$item" in
            TG_CF_HTTP_FALLBACK=*|TG_CF_DISABLE_TLS=*) flags+=("$item") ;;
        esac
    done
    case "$transport" in
        unset|tls) expected='' ;;
        http_fallback) expected='TG_CF_HTTP_FALLBACK=true' ;;
        http) expected='TG_CF_DISABLE_TLS=true' ;;
    esac
    [[ "${flags[*]}" == "$expected" ]] || {
        printf 'FAIL: cf_transport=%s produced [%s], expected [%s]\n' "$transport" "${flags[*]}" "$expected" >&2
        exit 1
    }
done

printf 'PASS: init/UCI mapping\n'
