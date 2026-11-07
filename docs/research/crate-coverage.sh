#!/usr/bin/env bash
# Покриття коду крейта власними тестами. Для qrier-store це єдиний вимір, бо fuzz-цілей у крейта немає
# (рішення власника), а docs/research/fuzz/coverage.sh міряє лише корпус fuzz-цілей.
# Запуск у контейнері: docker compose run --rm -T dev just store-coverage
#                      docker compose run --rm -T dev just sync-coverage
#                      docker compose run --rm -T dev just router-coverage
#
# Таблиця `<OUT>` лічить усе в src, зокрема модулі `#[cfg(test)]`. Таблиця `<OUT без .txt>-no-tests.txt`
# лічить лише функції поза модулями `tests`: сам тест завжди виконує власні рядки, тому перше число завищене.
#
# Формат рядка результату: файл|рядків|пропущено рядків|рядків, %|функцій|пропущено функцій|функцій, %|областей|пропущено областей|областей, %
# Лише файли crates/qrier-<крейт>/src. Збірка йде nightly, бо llvm-tools є лише в нього (ADR-0004), і в
# окремому target: інструментовані бінарні файли не мають змішуватися зі звичайними.
set -eu

NIGHTLY=nightly-2026-11-01
CRATE="${1:?крейт: store, sync, router або cli}"
OUT="${2:-docs/research/data/coverage-qrier-$CRATE.txt}"
case "$CRATE" in
store) OTHERS='crypto|bundle' ;;
sync) OTHERS='crypto|bundle|store' ;;
router) OTHERS='crypto|bundle|store|sync' ;;
cli) OTHERS='crypto|bundle|store|sync|router' ;;
*)
    echo "невідомий крейт: $CRATE" >&2
    exit 2
    ;;
esac
IGNORE="(/usr/local/|/rustc/|/\\.cargo/|/tests/|/examples/|test_rng|crates/qrier-($OTHERS)/)"
TRIPLE="$(rustc +"$NIGHTLY" -vV | sed -n 's/^host: //p')"
SYSROOT="$(rustc +"$NIGHTLY" --print sysroot)"
LLVM_COV="$SYSROOT/lib/rustlib/$TRIPLE/bin/llvm-cov"
LLVM_PROFDATA="$SYSROOT/lib/rustlib/$TRIPLE/bin/llvm-profdata"
export CARGO_TARGET_DIR=/mutation-target/coverage
PROFILES="$CARGO_TARGET_DIR/profiles"
export RUSTFLAGS="-C instrument-coverage"
export LLVM_PROFILE_FILE="$PROFILES/%p-%m.profraw"
export PROPTEST_DISABLE_FAILURE_PERSISTENCE=1

rm -rf "$PROFILES"
mkdir -p "$PROFILES" "$(dirname "$OUT")"

# Тести, що вбивають дочірній процес, теж пишуть профіль до вбивства лише частково, тому результат
# може бути трохи заниженим, але не завищеним.
cargo +"$NIGHTLY" test -p "qrier-$CRATE" --locked --lib --tests

BINARIES="$(cargo +"$NIGHTLY" test -p "qrier-$CRATE" --locked --lib --tests --no-run --message-format=json 2> /dev/null |
    sed -n 's/.*"executable":"\([^"]*\)".*"fresh":.*/\1/p')"
OBJECTS=""
for binary in $BINARIES; do
    OBJECTS="$OBJECTS --object $binary"
done

"$LLVM_PROFDATA" merge -sparse "$PROFILES"/*.profraw -o "$PROFILES/merged.profdata"

{
    echo "# qrier-$CRATE: покриття власними тестами крейта (--lib --tests), разом із модельним і аварійним"
    echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc +"$NIGHTLY" --version) профілів=$(ls "$PROFILES" | grep -c profraw)"
    echo "# файл|рядків|пропущено|рядків, %|функцій|пропущено|функцій, %|областей|пропущено|областей, %"
    # shellcheck disable=SC2086
    "$LLVM_COV" report $OBJECTS \
        -instr-profile="$PROFILES/merged.profdata" \
        -ignore-filename-regex="$IGNORE" |
        awk '
            /^-+$/ || /^Filename/ { next }
            /^TOTAL/ { printf "TOTAL|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", $8, $9, $10, $5, $6, $7, $2, $3, $4; next }
            /\.rs/ { n = split($1, parts, "/"); printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", parts[n], $8, $9, $10, $5, $6, $7, $2, $3, $4 }
        '
} > "$OUT"
cat "$OUT"

# Те саме без функцій модулів `tests`. Рахує coverage-no-tests.pl, бо підсумок `llvm-cov report` за файлами не
# застосовує фільтрів за іменем функції; без фільтра результат скрипту мусить збігтися із цим звітом, інакше прогін падає.
NO_TESTS="${OUT%.txt}-no-tests.txt"
# shellcheck disable=SC2086
"$LLVM_COV" export $OBJECTS -format=text \
    -instr-profile="$PROFILES/merged.profdata" \
    -ignore-filename-regex="$IGNORE" > "$PROFILES/export.json"
# shellcheck disable=SC2086
"$LLVM_COV" export $OBJECTS -format=lcov \
    -instr-profile="$PROFILES/merged.profdata" \
    -ignore-filename-regex="$IGNORE" > "$PROFILES/export.lcov"
perl docs/research/coverage-no-tests.pl "$PROFILES/export.json" "$PROFILES/export.lcov" --check "$OUT" > "$PROFILES/no-tests.txt"
{
    echo "# qrier-$CRATE: покриття власними тестами крейта без функцій модулів tests"
    echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc +"$NIGHTLY" --version)"
    echo "# файл|рядків|пропущено|рядків, %|функцій|пропущено|функцій, %|областей|пропущено|областей, %"
    cat "$PROFILES/no-tests.txt"
} > "$NO_TESTS"
cat "$NO_TESTS"

# Непокриті рядки разом із текстом: файл|рядок|текст. Поруч із таблицею, щоб причини можна було перевірити.
MISSED="${OUT%.txt}-missed.txt"
{
    echo "# рядки crates/qrier-$CRATE/src, які не виконав жоден тест; commit=$(git -c safe.directory='*' rev-parse HEAD)"
    # shellcheck disable=SC2086
    "$LLVM_COV" export $OBJECTS -format=lcov \
        -instr-profile="$PROFILES/merged.profdata" \
        -ignore-filename-regex="$IGNORE" |
        awk -F'[:,]' '
            /^SF:/ { file = $2; next }
            /^DA:/ && $3 == 0 {
                line = ""
                current = 0
                while ((getline text < file) > 0) { if (++current == $2) { line = text; break } }
                close(file)
                sub(/^ +/, "", line)
                n = split(file, parts, "/")
                printf "%s|%s|%s\n", parts[n], $2, line
            }
        '
} > "$MISSED"
wc -l "$MISSED"
