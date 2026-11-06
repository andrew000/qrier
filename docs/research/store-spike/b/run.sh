#!/usr/bin/env bash
set -uo pipefail
export SOURCE_DATE_EPOCH=1793750400
export CARGO_TARGET_DIR=/spike-target/t2
rm -rf /spike-target/s2; mkdir -p /spike-target/s2
cp -r /spike/Cargo.toml /spike/src /spike-target/s2/
cd /spike-target/s2
{
  cat /workspace/deny.toml
  cat <<'EOF'

[[licenses.exceptions]]
crate = "sqlcipher-src"
allow = ["blessing", "WTFPL"]
EOF
} > deny.toml
echo "=== repro: clean build 1"
rm -rf $CARGO_TARGET_DIR
cargo build --release --locked 2>/dev/null || cargo build --release 2>&1 | tail -1
sha256sum $CARGO_TARGET_DIR/release/store-spike2 | tee /tmp/a.sha
ls -la $CARGO_TARGET_DIR/release/store-spike2
cp $CARGO_TARGET_DIR/release/store-spike2 /tmp/s2-bin
echo "=== repro: clean build 2"
rm -rf $CARGO_TARGET_DIR
cargo build --release --locked 2>&1 | tail -1
sha256sum $CARGO_TARGET_DIR/release/store-spike2 | tee /tmp/b.sha
cmp /tmp/s2-bin $CARGO_TARGET_DIR/release/store-spike2 && echo REPRODUCIBLE
echo "=== build paths embedded"
strings $CARGO_TARGET_DIR/release/store-spike2 | grep -E 'spike-target|built on|^compiler:|OPENSSLDIR|ENGINESDIR' | head -12
echo "=== tree"
cargo tree -e normal,build --prefix none | sed -e 's/ (\*)//' | sort -u
echo "=== deny"
cargo deny check 2>&1 | grep -v '^ *[│|=]' | grep -v 'license-not-encountered\|deny.toml\|^ *[0-9]* │\|^$' | tail -20
BIN=$CARGO_TARGET_DIR/release/store-spike2
echo "=== logs"; $BIN logs 2>&1
echo "=== memsec"; $BIN memsec 2>&1
echo "=== walx"; $BIN walx 2>&1
echo "=== format"; $BIN format 2>&1
rm -rf /spike-target/db2
