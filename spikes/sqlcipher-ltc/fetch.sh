#!/usr/bin/env bash
# Вихідники спайку (docs/research/sqlcipher-libtomcrypt.md). Запуск у контейнері dev з кореня репозиторію.
# - SQLCipher 4.14.0 (SQLite 3.51.3): та сама амальгама, що в libsqlite3-sys 0.38.2 основної збірки.
# - libtomcrypt 1.18.2: реліз із GitHub; SHA-256 той самий, що закріплює sqlcipher-src (tools/releases.sh).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p src
REG=$(echo /usr/local/cargo/registry/src/index.crates.io-*)/libsqlite3-sys-0.38.2/sqlcipher
cp "$REG/sqlite3.c" "$REG/sqlite3.h" src/
echo "ea0bf0b08f688ca5d9312b2e33e7f81b3f4ae54b5016fb062ae1f2632a30a1b9  src/sqlite3.c" | sha256sum -c -
echo "91190701218669c31d2f56835c98882074ad051f2d38afee9f5b9c35d8406149  src/sqlite3.h" | sha256sum -c -
LTC=crypt-1.18.2.tar.xz
curl -fsSL -o "src/$LTC" "https://github.com/libtom/libtomcrypt/releases/download/v1.18.2/$LTC"
echo "96ad4c3b8336050993c5bc2cf6c057484f2b0f9f763448151567fbab5e767b84  src/$LTC" | sha256sum -c -
rm -rf src/libtomcrypt-1.18.2 && tar -xJf "src/$LTC" -C src
ls src
