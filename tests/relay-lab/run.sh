#!/bin/sh
# Use a unique Compose project and clean up only its disposable state.
set -eu
cd "$(dirname "$0")"
: "${RELAY_LAB_BIN:?set RELAY_LAB_BIN to the absolute Linux debug output path}"
project="tgws-relay-lab-$$"
log=$(mktemp)
lab_compose() {
    docker --context "${RELAY_LAB_CONTEXT:-colima}" compose -p "$project" -f compose.yml "$@"
}
lab_down() {
    lab_compose down --volumes --timeout 1
}
lab_cleanup() {
    lab_down
    rm -f "$log"
}
trap lab_cleanup EXIT
trap 'exit 1' INT TERM
lab_check() {
    lab_compose run --rm "$@" client >"$log" || { cat "$log"; return 1; }
    cat "$log"
    grep -q 'all checks passed' "$log"
}
lab_media() {
    # The inner shell receives the repeat flag as its first argument.
    # shellcheck disable=SC2016
    lab_compose run --rm --entrypoint /bin/sh client -ec '
        /bin-lab/tg-ws-proxy --relay --relay-transport faketls --pinned-upstream relay \
          --host 127.0.0.1 --quiet --pool-size 0 --secret dd11111111111111111111111111111111 &
        sleep 1
        /bin-lab/examples/relay-lab media
        if [ "$1" = again ]; then /bin-lab/examples/relay-lab media; fi
    ' sh "$1"
}

if [ "${1:-}" = live ]; then
    export RELAY_INTERNAL=false RELAY_MOCK=live
    lab_compose up -d coordinator volunteer
    sleep 12
    for _run in 1 2 3; do lab_check; done
    lab_compose logs coordinator
    exit 0
fi
export RELAY_INTERNAL=true RELAY_MOCK=1
lab_compose up -d dc coordinator volunteer second broken exhausted
sleep 8
lab_check
test "$(grep -c 'Tls Direct.*\[OK ' "$log")" -eq 2
test "$(grep -c 'Faketls Direct.*\[OK ' "$log")" -eq 2
lab_compose logs coordinator | grep 'DC-4 .*invalid Telegram resPQ'
lab_compose run --rm client --quiet --transparent --relay --pinned-upstream relay --check >"$log"
grep 'DC2  .*Relay OK' "$log"
grep 'DC4 media .*Relay —' "$log"
lab_compose stop -t 1 volunteer
: >"$log"
lab_media again >"$log" &
transfer=$!
for _try in $(seq 1 15); do
    if grep -q '64 byte echo verified' "$log"; then break; fi
    sleep 1
done
grep -q '64 byte echo verified' "$log"
lab_compose stop -t 1 coordinator
wait "$transfer"
cat "$log"
test "$(grep -c '1200000 byte echo verified' "$log")" -eq 2
lab_down

lab_compose up -d dc coordinator worker community
sleep 8
lab_check
grep -q 'Tls Worker' "$log"
if grep -q 'Community' "$log"; then exit 1; fi
lab_check -e TG_RELAY_ALLOW_DEFAULT_DOMAINS=true
grep -q 'Tls Community' "$log"
grep -q 'Faketls Community' "$log"
lab_media once
