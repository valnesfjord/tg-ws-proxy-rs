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
mtproto_pid=
racers=()

cleanup() {
    local pid
    for pid in "$proxy_pid" "$worker_pid" "$server_pid" "$mtproto_pid" "${racers[@]}"; do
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
for address in 149.154.167.51 95.161.76.100 203.0.113.42; do
    ip -n "$server" addr add "$address/32" dev lo
    ip -n "$router" route add "$address" via 198.18.0.2
    ip -n "$client" route add "$address" via 192.0.2.1
done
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
    ' sh "${TEST_STATE:-$work/state}" "$binary" --transparent --transparent-interface lan \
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

wait_for_tcp() {
    python3 - "$work/state/transparent.json" "${1:-0}" <<'PY'
import json, os, sys, time
for _ in range(150):
    with open(sys.argv[1]) as file:
        routes = json.load(file)["routes"]
        if os.fstat(file.fileno()).st_ino != int(sys.argv[2]) and any(
            row["dc"] == 2 and not row["media"] and row["tcp_ok"] == 4 for row in routes
        ):
            break
    time.sleep(.1)
else:
    raise SystemExit("DC2 probes did not confirm TCP for all four addresses")
PY
}

start_proxy --cf-worker-domain worker.example --cf-disable-tls --cf-ip 127.0.0.1 \
    --dc-ip 4:198.18.0.2 --socks-dc 2:203.0.113.42
wait_for_tcp
exchange 149.154.167.51 orig
exchange 2001:67c:4e8:f002::a orig
ip netns exec "$client" python3 - <<'PY'
import socket
with socket.create_connection(("149.154.167.51", 443), timeout=5) as conn:
    conn.sendall(b"\xef")
    conn.shutdown(socket.SHUT_WR)
    assert conn.recv(1) == b""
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
snapshot="$(stat -c %i "$work/state/transparent.json")"
kill -USR1 "$proxy_pid"
wait_for_tcp "$snapshot"
exchange 149.154.167.51 orig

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

worker_flags=(--cf-worker-domain worker.example --cf-disable-tls --cf-ip 127.0.0.1)
start_proxy --pinned-upstream cfworker "${worker_flags[@]}" --socks-dc 2:203.0.113.42,2:203.0.113.42
exchange 149.154.167.51 work || { cat "$work/"*.log >&2; exit 1; }
exchange 95.161.76.100 work
exchange 203.0.113.42 work
ip netns exec "$router" nft flush ruleset
exchange 149.154.167.51 orig
kill -TERM "$proxy_pid"
wait "$proxy_pid"
proxy_pid=
empty_rules

(run_proxy --check --pinned-upstream tcp --cf-worker-domain unavailable.invalid \
    --cf-disable-tls --cf-ip 127.0.0.2) >"$work/check-tcp.log" 2>&1 || { cat "$work/check-tcp.log" >&2; exit 1; }
(run_proxy --check --pinned-upstream cfworker "${worker_flags[@]}") >"$work/check-worker.log" 2>&1 ||
    { cat "$work/check-worker.log" >&2; exit 1; }
if (run_proxy --check --pinned-upstream ws --dc-ip 4:198.18.0.2 "${worker_flags[@]}") \
    >"$work/check-ws.log" 2>&1; then
    echo "Expected the WS check to exclude the working Worker" >&2
    exit 1
fi

secret=00112233445566778899aabbccddeeff
hostname=fixture.example
ip netns exec "$router" "$binary" --host 127.0.0.1 --port 49152 --secret "$secret" \
    --listen-faketls-domain "$hostname" --pinned-upstream tcp --pool-size 0 --no-outbound-proxy \
    >"$work/mtproto.log" 2>&1 &
mtproto_pid=$!
for _ in {1..50}; do
    grep -q 'Listening on' "$work/mtproto.log" && break
    sleep .1
done
hostname_hex="$(python3 -c 'import sys; print(sys.argv[1].encode().hex())' "$hostname")"
(run_proxy --check --pinned-upstream mtproto --mtproto-proxy "127.0.0.1:49152:ee${secret}${hostname_hex}") \
    >"$work/check-mtproto.log" 2>&1 || { cat "$work/check-mtproto.log" "$work/mtproto.log" >&2; exit 1; }
kill -TERM "$mtproto_pid"
wait "$mtproto_pid" || [[ "$?" -eq 143 ]]
mtproto_pid=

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
if [ -n "${TEST_RACE_GATES:-}" ]; then
    if [ "$1" = --check ]; then
        "$TEST_NFT" "$@" || exit
        touch "$TEST_RACE_GATES/$TEST_SLOT"
        for _ in $(seq 1 80); do
            [ -e "$TEST_RACE_GATES/1" ] && [ -e "$TEST_RACE_GATES/2" ] && exit 0
            sleep .05
        done
        exit 1
    fi
elif [ "$1" = -f ]; then
    echo "fixture failure after policy routing" >&2
    exit 1
fi
exec "$TEST_NFT" "$@"
SH
chmod +x "$work/commands/nft"
test_nft="$(command -v nft)"
if (TEST_NFT="$test_nft" PATH="$work/commands:$PATH" \
    run_proxy --pinned-upstream tcp) >"$work/rollback.log" 2>&1; then
    echo "Expected the injected rule apply error" >&2
    exit 1
fi
grep -q 'fixture failure after policy routing' "$work/rollback.log"
empty_rules

# Both instances finish their preflight before either applies, while their
# state directories and listening ports are independent.
mkdir "$work/gates"
for slot in 1 2; do
    mkdir -m 700 "$work/race-$slot"
    (TEST_NFT="$test_nft" PATH="$work/commands:$PATH" \
        TEST_STATE="$work/race-$slot" TEST_RACE_GATES="$work/gates" TEST_SLOT="$slot" \
        run_proxy --port "$((1500 + slot))" --pinned-upstream cfworker "${worker_flags[@]}") \
        >"$work/race-$slot.log" 2>&1 &
    racers+=("$!")
done
winner=
for _ in {1..100}; do
    for slot in 1 2; do
        if [[ -s "$work/race-$slot/transparent.json" ]]; then
            winner=$((slot - 1))
            break
        fi
    done
    [[ -n "$winner" ]] && ! kill -0 "${racers[1 - winner]}" 2>/dev/null && break
    sleep .1
done
if [[ -z "$winner" ]] || kill -0 "${racers[1 - winner]}" 2>/dev/null; then
    cat "$work"/race-*.log >&2
    exit 1
fi
loser=$((1 - winner))
if wait "${racers[loser]}"; then
    echo "Expected only one transparent instance to install policy routing" >&2
    exit 1
fi
unset "racers[$loser]"
grep -q 'File exists' "$work/race-$((loser + 1)).log"
exchange 149.154.167.51 work
kill -TERM "${racers[winner]}"
wait "${racers[winner]}"
racers=()
empty_rules

printf 'PASS: transparent IPv4/IPv6, mapped endpoints, UDP bypass, TCP health and replay, pins and FakeTLS checks, crash and flush recovery, concurrent startup, collision and rollback\n'
