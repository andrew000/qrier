#!/usr/bin/env bash
# Відтворює зовнішні вектори з першоджерел: джерела закріплено за commit і sha256.
# Запуск у контейнері з кореня репозиторію:
#   docker compose run --rm dev bash crates/qrier-crypto/tests/vectors/fetch.sh
set -euo pipefail

cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

acvp_commit=a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324
acvp_base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$acvp_commit/gen-val/json-files"

fetch_acvp() {
    local name=$1 sum=$2 parameter_set=$3
    curl -fsSL -o "$work/$name.json" "$acvp_base/$name/internalProjection.json"
    echo "$sum  $work/$name.json" | sha256sum -c --quiet -
    cargo run --quiet --locked -p qrier-crypto --example filter_acvp -- \
        "$work/$name.json" "acvp/$name.json" "$parameter_set"
}

mkdir -p acvp
fetch_acvp ML-KEM-keyGen-FIPS203 d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b ML-KEM-768
fetch_acvp ML-KEM-encapDecap-FIPS203 a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f ML-KEM-768
fetch_acvp ML-DSA-keyGen-FIPS204 e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf ML-DSA-65
fetch_acvp ML-DSA-sigGen-FIPS204 72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22 ML-DSA-65
fetch_acvp ML-DSA-sigVer-FIPS204 47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437 ML-DSA-65

curl -fsSL -o blake3-test-vectors.json \
    https://raw.githubusercontent.com/BLAKE3-team/BLAKE3/1.8.2/test_vectors/test_vectors.json
echo "dcb91ea8accc77e6d6e632af7cdc1a99a9f3ae78cf648da595c7d064db32f624  blake3-test-vectors.json" | sha256sum -c --quiet -

# Вектори cacophony беруться зі закріпленого крейта `snow` у реєстрі Cargo: мережа не потрібна.
cacophony="$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/snow-0.10.0/tests/vectors/cacophony.txt)"
echo "3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae  $cacophony" | sha256sum -c --quiet -
cargo run --quiet --locked -p qrier-crypto --example filter_cacophony -- "$cacophony" noise-cacophony.json
