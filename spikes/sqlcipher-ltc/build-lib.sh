#!/usr/bin/env bash
# Статична libsqlcipher.a із провайдером libtomcrypt замість OpenSSL (спайк, docs/research/sqlcipher-libtomcrypt.md).
# Запуск у контейнері dev після fetch.sh. Результат: out/lib/libsqlcipher.a і out/include/sqlite3.h — їх
# підхоплює libsqlite3-sys 0.38.2 у режимі зовнішньої бібліотеки (фіча `sqlcipher`, SQLCIPHER_LIB_DIR,
# SQLCIPHER_INCLUDE_DIR, SQLCIPHER_STATIC=1) без жодних патчів крейта.
set -euo pipefail
cd "$(dirname "$0")"
LTC=src/libtomcrypt-1.18.2
mkdir -p out/lib out/include out/obj

# libtomcrypt: власний makefile релізу, лише з -fPIC (Rust лінкує PIE). Оптимізація — типова для makefile (-O3).
start=$(date +%s)
make -s -C "$LTC" -j"$(nproc)" CFLAGS="-fPIC" libtomcrypt.a >/dev/null
ltc_done=$(date +%s)

# SQLCipher: ті самі -D, що libsqlite3-sys 0.38.2 ставить для bundled-sqlcipher під Linux, плюс провайдер.
cc -c -O3 -fPIC -ffunction-sections -fdata-sections -w \
    -I"$LTC/src/headers" \
    -DSQLITE_CORE -DSQLITE_DEFAULT_FOREIGN_KEYS=1 -DSQLITE_ENABLE_API_ARMOR -DSQLITE_ENABLE_COLUMN_METADATA \
    -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS5 \
    -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_LOAD_EXTENSION=1 -DSQLITE_ENABLE_MEMORY_MANAGEMENT \
    -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_STAT4 -DSQLITE_SOUNDEX -DSQLITE_THREADSAFE=1 -DSQLITE_USE_URI \
    -DHAVE_USLEEP=1 -DHAVE_ISNAN -D_POSIX_THREAD_SAFE_FUNCTIONS -DHAVE_LOCALTIME_R \
    -DSQLITE_HAS_CODEC -DSQLITE_TEMP_STORE=2 -DSQLITE_EXTRA_INIT=sqlcipher_extra_init \
    -DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown -DHAVE_STDINT_H=1 \
    -DSQLCIPHER_CRYPTO_LIBTOMCRYPT \
    -o out/obj/sqlite3.o src/sqlite3.c
sql_done=$(date +%s)

# Один архів: SQLCipher і всі об'єкти libtomcrypt, тож порядок лінкування не важливий.
rm -f out/lib/libsqlcipher.a
cp "$LTC/libtomcrypt.a" out/lib/libsqlcipher.a
ar rcs out/lib/libsqlcipher.a out/obj/sqlite3.o
cp src/sqlite3.h out/include/
echo "libtomcrypt: $((ltc_done - start)) с, sqlite3.c: $((sql_done - ltc_done)) с"
ls -l out/lib/libsqlcipher.a
echo "символи OpenSSL в архіві (має бути 0): $(nm out/lib/libsqlcipher.a 2>/dev/null | grep -c -E ' U (EVP_|OPENSSL_|RAND_|HMAC|PKCS5_)' || true)"
