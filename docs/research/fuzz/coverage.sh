#!/usr/bin/env bash
# Покриття за рядками для кожної fuzz-цілі крейта на корпусі з репозиторію.
# Запуск у контейнері: docker compose run --rm dev just fuzz-coverage <крейт>
#
# Формат рядка результату: ціль|файл|рядків|пропущено|покрито, %
# Лише файли crates/qrier-<крейт>/src; залежності й сам код цілі не лічаться.
set -eu

NIGHTLY=nightly-2026-11-01
CRATE="${1:-crypto}"
OUT="${2:-docs/research/data/coverage-qrier-$CRATE.txt}"
SOURCES="$PWD/crates/qrier-$CRATE/src"
TRIPLE="$(rustc +"$NIGHTLY" -vV | sed -n 's/^host: //p')"
SYSROOT="$(rustc +"$NIGHTLY" --print sysroot)"
LLVM_COV="$SYSROOT/lib/rustlib/$TRIPLE/bin/llvm-cov"
# `cargo fuzz coverage` кладе інструментовані бінарники в target/ кореня, а не в CARGO_TARGET_DIR.
TARGET_DIR=target
TARGETS="$(sed -n "s/^name = \"\($CRATE"'_[a-z_]*\)"$/\1/p' fuzz/Cargo.toml)"
# Цілі qrier-sync тягнуть SQLCipher: збірка покриття дає на його глобальних змінних хибне спрацювання
# ASan odr-violation і зупиняється до першого входу. Сам вимір від цієї перевірки не залежить.
export ASAN_OPTIONS=detect_odr_violation=0

mkdir -p "$(dirname "$OUT")"
{
    echo "# qrier-$CRATE: покриття за рядками на мінімізованому корпусі fuzz/corpus"
    echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc +"$NIGHTLY" --version)"
    echo "# ціль|файл|рядків|пропущено|покрито, %"
    for target in $TARGETS; do
        cargo +"$NIGHTLY" fuzz coverage "$target" > /dev/null 2>&1
        binary="$TARGET_DIR/$TRIPLE/coverage/$TRIPLE/release/$target"
        "$LLVM_COV" report "$binary" \
            -instr-profile="fuzz/coverage/$target/coverage.profdata" \
            -ignore-filename-regex='(/usr/local/|/rustc/|fuzz_targets|test_rng)' \
            "$SOURCES" 2>/dev/null |
            awk -v target="$target" '
                /^-+$/ || /^Filename/ { next }
                /^TOTAL/ { printf "%s|TOTAL|%s|%s|%s\n", target, $8, $9, $10; next }
                /\.rs/ { n = split($1, parts, "/"); printf "%s|%s|%s|%s|%s\n", target, parts[n], $8, $9, $10 }
            '
    done
} > "$OUT"
echo "Результат: $OUT"
