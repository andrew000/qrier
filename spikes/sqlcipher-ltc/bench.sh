#!/usr/bin/env bash
# Продуктивність і вартість збірки: OpenSSL (основна збірка) проти libtomcrypt (спайк). Запуск у контейнері dev
# після fetch.sh і setup-store.sh. Вивід — у docs/research/data/sqlcipher-ltc/ (каталог задає перший аргумент).
set -euo pipefail
cd "$(dirname "$0")"
out=${1:-/workspace/docs/research/data/sqlcipher-ltc}
mkdir -p "$out"
commit=$(git -c safe.directory=/workspace rev-parse --short HEAD)
export QRIER_COMMIT="$commit" QRIER_TREE=spike
export SQLCIPHER_LIB_DIR="$PWD/out/lib" SQLCIPHER_INCLUDE_DIR="$PWD/out/include" SQLCIPHER_STATIC=1

# 1. Збірка з нуля: окремі порожні target-каталоги, лише крейт сховища з його C-кодом.
{
    echo "# збірка з нуля, release, $(nproc) ядер, commit $commit"
    rm -rf /tmp/t-ssl /tmp/t-ltc
    s=$(date +%s); (cd /workspace && CARGO_TARGET_DIR=/tmp/t-ssl cargo build -q --release --locked -p qrier-store); e=$(date +%s)
    printf 'openssl\tcargo build -p qrier-store (OpenSSL + SQLCipher + Rust)\t%s s\n' "$((e - s))"
    s=$(date +%s); bash build-lib.sh >/dev/null 2>&1; m=$(date +%s)
    (cd ltc && CARGO_TARGET_DIR=/tmp/t-ltc cargo build -q --release -p qrier-store); e=$(date +%s)
    printf 'libtomcrypt\tbuild-lib.sh (libtomcrypt + SQLCipher)\t%s s\n' "$((m - s))"
    printf 'libtomcrypt\tcargo build -p qrier-store (Rust)\t%s s\n' "$((e - m))"
    rm -rf /tmp/t-ssl /tmp/t-ltc
} 2>&1 | tee "$out/build-time.tsv"

# 2. Розмір: та сама проба (probe.rs) обома провайдерами, release як в основному профілі (strip, lto).
(cd ltc && CARGO_TARGET_DIR=/cargo-target/spike-ltc cargo build -q --release -p probe)
(cd openssl && CARGO_TARGET_DIR=/cargo-target/spike-openssl cargo build -q --release -p probe)
{
    echo "# розмір бінарника probe (release: lto fat, strip)"
    printf 'openssl\t%s\n' "$(stat -c %s /cargo-target/spike-openssl/release/probe)"
    printf 'libtomcrypt\t%s\n' "$(stat -c %s /cargo-target/spike-ltc/release/probe)"
} | tee "$out/size.tsv"

# 3. bench_reconcile, зерно 1, по черзі: OpenSSL, libtomcrypt, OpenSSL, libtomcrypt.
(cd /workspace && CARGO_TARGET_DIR=/cargo-target/spike-openssl cargo build -q --release --locked -p qrier-store --example bench_reconcile)
(cd ltc && CARGO_TARGET_DIR=/cargo-target/spike-ltc cargo build -q --release -p qrier-store --example bench_reconcile)
for round in 1 2; do
    /cargo-target/spike-openssl/release/examples/bench_reconcile 1 > "$out/bench-openssl-$round.tsv"
    /cargo-target/spike-ltc/release/examples/bench_reconcile 1 > "$out/bench-libtomcrypt-$round.tsv"
done
ls -l "$out"
