#!/bin/sh
# Apple Silicon → static Linux binaries for Colima. Rust's linker handles
# the Cortex-A53 workaround that Zig 0.15's linker does not understand.
set -eu
cd "$(dirname "$0")/../.."
mkdir -p target/relay-toolchain
cat > target/relay-toolchain/cc <<'CC'
#!/bin/sh
# cc-rs adds Rust's target spelling. Zig expects the shorter Linux triple.
for arg do
    shift
    [ "$arg" = --target=aarch64-unknown-linux-musl ] || set -- "$@" "$arg"
done
exec zig cc -target aarch64-linux-musl -fno-sanitize=all "$@"
CC
cat > target/relay-toolchain/ar <<'AR'
#!/bin/sh
exec zig ar "$@"
AR
chmod +x target/relay-toolchain/cc target/relay-toolchain/ar
export CC_aarch64_unknown_linux_musl="$PWD/target/relay-toolchain/cc"
export AR_aarch64_unknown_linux_musl="$PWD/target/relay-toolchain/ar"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
cargo build --locked --target aarch64-unknown-linux-musl --features relay-lab \
  --bins --example relay-lab -p tg-ws-proxy-rs -p tg-ws-relay-coordinator
