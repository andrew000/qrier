#!/usr/bin/env bash
set -uo pipefail
export SOURCE_DATE_EPOCH=1793750400
RV=0.40.2
export CARGO_TARGET_DIR=/spike-target/t3
rm -rf /spike-target/s3; mkdir -p /spike-target/s3
cp -r /spike/src /spike-target/s3/
cat > /spike-target/s3/Cargo.toml <<EOF
[package]
name = "store-spike2"
version = "0.0.0"
edition = "2024"
license = "MIT OR Apache-2.0"
publish = false

[dependencies]
rusqlite = { version = "=$RV", default-features = false, features = ["bundled-sqlcipher-vendored-openssl"] }
libsqlite3-sys = "=0.38.2"

[profile.release]
incremental = false
codegen-units = 1
panic = "abort"
strip = true
lto = "fat"

[workspace]
EOF
cd /spike-target/s3
cp /workspace/deny.toml deny.toml
time cargo build --release 2>&1 | tail -2
echo "=== tree"
cargo tree -e normal,build --prefix none | sed -e 's/ (\*)//' | sort -u
echo "=== licences"
cargo tree -e normal,build --format '{p} [{l}]' --prefix none | sed -e 's/ (\*)//' | sort -u | grep -v -E 'MIT( OR Apache-2.0)?\]|MIT/Apache-2.0\]'
echo "=== reverse deps of openssl crates"
cargo tree -e normal,build -i openssl-src 2>&1 | head; cargo tree -e normal,build -i openssl-sys 2>&1 | head; cargo tree -i openssl 2>&1 | head -2
echo "=== deny, project config unchanged"
cargo deny check 2>&1 | grep -v '^ *[│|=]' | grep -v 'license-not-encountered\|deny.toml\|^ *[0-9]* │\|^$' | tail -12
BIN=$CARGO_TARGET_DIR/release/store-spike2
cat > /tmp/ver.sql <<'EOF'
EOF
echo "=== logs"; $BIN logs 2>&1 | tail -12
echo "=== walx"; $BIN walx 2>&1
echo "=== format"; $BIN format 2>&1 | grep -v 'ERROR CORE'
echo "=== wrongkey"; $BIN wrongkey 2>&1
rm -rf /spike-target/db2
