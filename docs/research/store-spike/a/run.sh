#!/usr/bin/env bash
# Виконується в контейнері: копія спайка в окремому томі, щоб не писати в scratchpad.
set -uo pipefail
export CARGO_TARGET_DIR=/spike-target/target
rm -rf /spike-target/src-copy/src; mkdir -p /spike-target/src-copy
cp -r /spike/Cargo.toml /spike/src /spike-target/src-copy/
cp /workspace/deny.toml /spike-target/src-copy/deny.toml
cd /spike-target/src-copy
rustc --version
echo "=== build: vendored OpenSSL, no clang"
cargo build --release 2>&1 | tail -2
echo "=== deny"
cargo deny check 2>&1 | grep -v '^ *[│|=]' | tail -40
BIN=$CARGO_TARGET_DIR/release/store-spike
ls -la $BIN; ldd $BIN
echo "=== info"; $BIN info
echo "=== prealloc"; $BIN prealloc 256
echo "=== tail"; $BIN tail
echo "=== speed"; $BIN speed
echo "=== recon"; $BIN recon 10000
rm -rf /spike-target/db

echo "=== build: system OpenSSL (dynamic)"
export CARGO_TARGET_DIR=/spike-target/target-system
time cargo build --release --no-default-features --features system 2>&1 | tail -1
ldd $CARGO_TARGET_DIR/release/store-spike
$CARGO_TARGET_DIR/release/store-spike info | head -4
rm -rf /spike-target/db
echo "=== vendored clean build time"
rm -rf /spike-target/target
export CARGO_TARGET_DIR=/spike-target/target
time cargo build --release 2>&1 | tail -1
