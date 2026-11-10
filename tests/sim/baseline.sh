#!/usr/bin/env bash
# Регресія S1 «побайтово як базова» (рішення власника 2026-11-10).
#
#   baseline.sh record <каталог прогону> <файл хешів>   — записати хеші базового прогону
#   baseline.sh check  <каталог прогону> <файл хешів>   — звірити прогін із базовим; код 1, якщо різниця
#
# Звіряються дані: messages-*.csv і meetings-*.csv без першого рядка (у ньому commit і версія rustc) і
# таблиця criterion.md. Не звіряються summary-*.txt і timing-*.csv: там є час виконання в мілісекундах,
# що від прогону до прогону інший.
set -euo pipefail

mode="$1"
run="$2"
hashes="$3"

digest() {
    local dir="$1" file
    for file in $(cd "$dir" && ls messages-*.csv meetings-*.csv | LC_ALL=C sort); do
        printf '%s  %s\n' "$(tail -n +2 "$dir/$file" | sha256sum | cut -d' ' -f1)" "$file"
    done
    printf '%s  %s\n' "$(sed -n '/^| Зерно/,/^$/p' "$dir/criterion.md" | sha256sum | cut -d' ' -f1)" "criterion.md (таблиця)"
}

case "$mode" in
    record)
        digest "$run" > "$hashes"
        echo "записано: $hashes ($(wc -l < "$hashes") файлів)"
        ;;
    check)
        if diff -u "$hashes" <(digest "$run"); then
            echo "S1 побайтово як базова: $run"
        else
            echo "S1 відрізняється від базової ($hashes): поведінку змінено, потрібне пояснення або рішення власника про нову базову" >&2
            exit 1
        fi
        ;;
    *)
        echo "використання: baseline.sh record|check <каталог прогону> <файл хешів>" >&2
        exit 2
        ;;
esac
