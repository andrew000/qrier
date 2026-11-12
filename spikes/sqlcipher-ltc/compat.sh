#!/usr/bin/env bash
# Сумісність файлів профілю між збірками OpenSSL і libtomcrypt на справжньому профілі (64 МіБ, 4096-байтові
# сторінки, ті самі PRAGMA, що ставить qrier-store). Запуск у контейнері dev після build-lib.sh і setup-store.sh.
set -euo pipefail
cd "$(dirname "$0")"
export SQLCIPHER_LIB_DIR="$PWD/out/lib" SQLCIPHER_INCLUDE_DIR="$PWD/out/include" SQLCIPHER_STATIC=1
(cd ltc && CARGO_TARGET_DIR=/cargo-target/spike-ltc cargo build --release -q -p probe)
(cd openssl && CARGO_TARGET_DIR=/cargo-target/spike-openssl cargo build --release -q -p probe)
LTC=/cargo-target/spike-ltc/release/probe
SSL=/cargo-target/spike-openssl/release/probe
work=$(mktemp -d)
step() { echo "--- $*"; }

step "OpenSSL створює A (500 bundle) і читає"
$SSL create "$work/a" 500; $SSL read "$work/a" | tee "$work/a-ssl-1"
step "libtomcrypt читає A"
$LTC read "$work/a" | tee "$work/a-ltc-1"
step "libtomcrypt дописує в A 200 bundle"
$LTC append "$work/a" 200
step "OpenSSL читає A після запису libtomcrypt"
$SSL read "$work/a" | tee "$work/a-ssl-2"
step "libtomcrypt читає A"
$LTC read "$work/a" | tee "$work/a-ltc-2"
step "libtomcrypt створює B (500 bundle), OpenSSL читає й дописує, libtomcrypt читає"
$LTC create "$work/b" 500; $LTC read "$work/b" | tee "$work/b-ltc-1"
$SSL read "$work/b" | tee "$work/b-ssl-1"
$SSL append "$work/b" 200; $LTC read "$work/b" | tee "$work/b-ltc-2"; $SSL read "$work/b" | tee "$work/b-ssl-2"

step "Підсумок: однакові вміст і PRAGMA (крім провайдера)"
same() { diff <(grep -v cipher_provider "$1") <(grep -v cipher_provider "$2") >/dev/null && echo "збіг: $1 = $2" || { echo "РОЗБІЖНІСТЬ: $1 vs $2"; exit 1; }; }
cd "$work"
same a-ssl-1 a-ltc-1; same a-ssl-2 a-ltc-2; same b-ltc-1 b-ssl-1; same b-ltc-2 b-ssl-2
grep -h '^bundles' a-ssl-1 a-ssl-2 b-ltc-1 b-ltc-2
rm -rf "$work"
