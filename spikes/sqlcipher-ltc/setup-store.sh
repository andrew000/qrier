#!/usr/bin/env bash
# Копія crates/qrier-store у ltc/qrier-store: код без змін, у маніфесті інший шлях до SQLCipher —
# зовнішня libsqlcipher.a з build-lib.sh (фіча `sqlcipher`) замість bundled-sqlcipher-vendored-openssl.
# Запуск у контейнері dev з кореня репозиторію.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf ltc/qrier-store
cp -r /workspace/crates/qrier-store ltc/qrier-store
cp /workspace/Cargo.lock ltc/Cargo.lock
cp /workspace/Cargo.lock openssl/Cargo.lock
m=ltc/qrier-store/Cargo.toml
sed -i \
    -e 's|^libsqlite3-sys = .*|libsqlite3-sys = { version = "=0.38.2", default-features = false, features = ["sqlcipher", "bundled_bindings"] }|' \
    -e 's|^rusqlite = .*|rusqlite = { version = "=0.40.2", default-features = false, features = ["sqlcipher"] }|' \
    -e 's|path = "\.\./qrier-bundle"|path = "/workspace/crates/qrier-bundle"|' \
    -e 's|path = "\.\./qrier-crypto"|path = "/workspace/crates/qrier-crypto"|' "$m"
# Відносні шляхи до допоміжного генератора qrier-crypto з тестів і прикладу.
sed -i 's|#\[path = "\.\./\.\./\.\./qrier-crypto/src/test_rng.rs"\]|#[path = "/workspace/crates/qrier-crypto/src/test_rng.rs"]|' ltc/qrier-store/tests/common/mod.rs
sed -i 's|#\[path = "\.\./\.\./qrier-crypto/src/test_rng.rs"\]|#[path = "/workspace/crates/qrier-crypto/src/test_rng.rs"]|' ltc/qrier-store/examples/bench_reconcile.rs
diff <(sed -n '/^\[dependencies\]/,$p' /workspace/crates/qrier-store/Cargo.toml) <(sed -n '/^\[dependencies\]/,$p' "$m") || true
# Єдина свідома зміна тестів: закріплений провайдер і його версія (ADR-0024) тепер libtomcrypt 1.18.2.
sed -i -e 's|("cipher_provider", "openssl")|("cipher_provider", "libtomcrypt")|' \
    -e 's|\.starts_with("OpenSSL 3\.6\.3")|.starts_with("1.18.2")|' ltc/qrier-store/tests/deniable.rs
grep -n '"libtomcrypt"\|"1.18.2"' ltc/qrier-store/tests/deniable.rs
perl -0pi -e 's/(PRAGMA cipher_provider"\)\.unwrap\(\),\n\s*)"openssl"/$1"libtomcrypt"/' ltc/qrier-store/tests/migrate.rs
grep -n '"libtomcrypt"' ltc/qrier-store/tests/migrate.rs
