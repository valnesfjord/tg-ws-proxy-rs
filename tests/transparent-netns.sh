#!/usr/bin/env bash
# Run as root on Linux with iproute2, nftables, Python 3 and OpenSSL.
set -euo pipefail

binary="$(realpath "${1:?pass the path to the Linux tg-ws-proxy binary}")"
fixtures="$(dirname "$(realpath "$0")")/common/transparent_backend.py"
work="$(mktemp -d)"
router="tgt-r-$$"
client="tgt-c-$$"
server="tgt-s-$$"
proxy_pid=
server_pid=
worker_pid=

cleanup() {
    local pid
    for pid in "$proxy_pid" "$worker_pid" "$server_pid"; do
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    for ns in "$router" "$client" "$server"; do ip netns del "$ns" 2>/dev/null || true; done
    rm -rf "$work"
}
trap cleanup EXIT

for ns in "$router" "$client" "$server"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done
ip -n "$router" link add lan type veth peer name eth netns "$client"
ip -n "$router" link add wan type veth peer name eth netns "$server"
for device in lan wan; do ip -n "$router" link set "$device" up; done
for ns in "$client" "$server"; do ip -n "$ns" link set eth up; done
ip -n "$router" addr add 192.0.2.1/24 dev lan
ip -n "$router" addr add 198.18.0.1/24 dev wan
ip -n "$client" addr add 192.0.2.2/24 dev eth
ip -n "$server" addr add 198.18.0.2/24 dev eth
ip -n "$server" addr add 149.154.167.51/32 dev lo
ip -n "$router" route add 149.154.167.51 via 198.18.0.2
ip -n "$client" route add 149.154.167.51 via 192.0.2.1
ip -n "$server" route add 192.0.2.0/24 via 198.18.0.1

ip -n "$router" addr add fd42:1::1/64 dev lan nodad
ip -n "$router" addr add fd42:2::1/64 dev wan nodad
ip -n "$client" addr add fd42:1::2/64 dev eth nodad
ip -n "$server" addr add fd42:2::2/64 dev eth nodad
ip -n "$server" addr add 2001:67c:4e8:f002::a/128 dev lo nodad
ip -n "$router" -6 route add 2001:67c:4e8:f002::a via fd42:2::2
ip -n "$client" -6 route add 2001:67c:4e8:f002::a via fd42:1::1
ip -n "$server" -6 route add fd42:1::/64 via fd42:2::1
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

mkdir -m 700 "$work/state"
ip netns exec "$server" python3 "$fixtures" telegram "$work/silent" >"$work/server.log" 2>&1 &
server_pid=$!
ip netns exec "$router" python3 "$fixtures" worker >"$work/worker.log" 2>&1 &
worker_pid=$!

run_proxy() {
    # shellcheck disable=SC2016 # The inner shell expands its own arguments.
    exec ip netns exec "$router" unshare -m sh -c '
        set -e
        mount --make-rprivate /
        mount -t tmpfs tmpfs /var/run
        mkdir -m 700 /var/run/tg-ws-proxy-rs
        mount --bind "$1" /var/run/tg-ws-proxy-rs
        shift
        exec "$@"
    ' sh "$work/state" "$binary" --transparent --transparent-interface lan \
        --no-outbound-proxy --pool-size 0 "$@"
}

start_proxy() {
    run_proxy "$@" >"$work/proxy.log" 2>&1 &
    # Signal the Rust process, not the shell process running the wrapper.
    proxy_pid=$!
    for _ in {1..100}; do
        if [[ -s "$work/state/transparent.json" ]]; then
            local pid
            pid="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$work/state/transparent.json")"
            if [[ "$(readlink "/proc/$pid/exe" || true)" == "$binary" ]]; then
                proxy_pid="$pid"
                return
            fi
        fi
        sleep .1
    done
    cat "$work/proxy.log" >&2
    return 1
}

exchange() {
    ip netns exec "$client" python3 - "$1" "$2" <<'PY'
import socket, sys
with socket.create_connection((sys.argv[1], 443), timeout=5) as conn:
    conn.sendall(b"\xef\x01test")
    answer = conn.makefile("rb").read(5)
    assert answer == b"\x01" + sys.argv[2].encode(), answer
PY
}

empty_rules() {
    local family
    if ip netns exec "$router" nft list tables | grep -q tg_ws_proxy_rs; then
        return 1
    fi
    for family in -4 -6; do
        if ip -n "$router" "$family" rule show | grep -q 10443 ||
            ip -n "$router" "$family" route show table all | grep -q 10443; then
            return 1
        fi
    done
}

start_proxy --cf-worker-domain worker.example --cf-disable-tls --cf-ip 127.0.0.1 --dc-ip 4:198.18.0.2
python3 - "$work/state/transparent.json" <<'PY'
import json, sys, time
for _ in range(150):
    with open(sys.argv[1]) as file:
        if any(row["dc"] == 2 and not row["media"] and row["tcp_ok"] == 2
               for row in json.load(file)["routes"]):
            break
    time.sleep(.1)
else:
    raise SystemExit("DC2 IPv4 and IPv6 probes did not confirm TCP")
PY
exchange 149.154.167.51 orig
exchange 2001:67c:4e8:f002::a orig
ip netns exec "$client" python3 - <<'PY'
import socket
with socket.create_connection(("149.154.167.51", 443), timeout=5) as conn:
    conn.sendall(b"\xef\x01bulk" + bytes(65536))
    assert conn.makefile("rb").read(5) == b"\x01bulk"
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
    conn.settimeout(2)
    conn.sendto(b"udp", ("149.154.167.51", 443))
    assert conn.recv(10) == b"udp"
PY
touch "$work/silent"
exchange 149.154.167.51 work || { cat "$work/"*.log >&2; exit 1; }
grep -q 'failed before reply; trying the upstream ladder' "$work/proxy.log"
rm "$work/silent"

kill -KILL "$proxy_pid"
for _ in {1..50}; do [[ ! -e "/proc/$proxy_pid" ]] && break; sleep .1; done
proxy_pid=
exchange 149.154.167.51 orig
start_proxy --pinned-upstream tcp
exchange 149.154.167.51 orig
kill -TERM "$proxy_pid"
for _ in {1..50}; do [[ ! -e "/proc/$proxy_pid" ]] && break; sleep .1; done
proxy_pid=
empty_rules

start_proxy --pinned-upstream cfworker --cf-worker-domain worker.example --cf-disable-tls --cf-ip 127.0.0.1
exchange 149.154.167.51 work || { cat "$work/"*.log >&2; exit 1; }
kill -TERM "$proxy_pid"
wait "$proxy_pid"
proxy_pid=
empty_rules

ip -n "$router" rule add priority 10443 lookup main
if (run_proxy --pinned-upstream tcp) >"$work/collision.log" 2>&1; then
    echo "Expected collision to prevent startup" >&2
    exit 1
fi
grep -q 'conflicts with an existing' "$work/collision.log"
ip -n "$router" rule show | grep -q '10443:.*lookup main'
ip -n "$router" rule del priority 10443 lookup main
empty_rules

mkdir "$work/commands"
cat >"$work/commands/nft" <<'SH'
#!/bin/sh
if [ "$1" = -f ]; then
    echo "fixture failure after policy routing" >&2
    exit 1
fi
exec "$TEST_NFT" "$@"
SH
chmod +x "$work/commands/nft"
test_nft="$(command -v nft)"
if (export TEST_NFT="$test_nft" PATH="$work/commands:$PATH"
    run_proxy --pinned-upstream tcp) >"$work/rollback.log" 2>&1; then
    echo "Expected the injected rule apply error" >&2
    exit 1
fi
grep -q 'fixture failure after policy routing' "$work/rollback.log"
empty_rules
printf 'PASS: transparent IPv4/IPv6, UDP bypass, TCP response timeout, Worker replay, pins, crash recovery, collision and rollback\n'
