#!/usr/bin/env bash
# Фаззинг цілей fuzz/fuzz_targets по SECONDS секунд, JOBS цілей одночасно (рівні перевірок, AGENTS.md §8).
# Запуск у контейнері dev: just fuzz-all [секунд] [одночасно] [цілі]. Цілі — через пробіл; порожньо — усі (так їх бере
# випускний рівень, а повний — лише цілі змінених крейтів). Спершу одна збірка цілей, потім кожна ціль — своїм процесом
# libFuzzer з корпусом fuzz/corpus/<ціль>; журнали — dist/fuzz-all/<ціль>.log. Падіння будь-якої цілі (код не 0, файл
# у fuzz/artifacts/<ціль>/) — помилка рецепта; підсумок друкується в кінці.
set -euo pipefail

seconds="${1:-600}"
jobs="${2:-6}"
wanted="${3:-}"
toolchain=+nightly-2026-11-01
logs=dist/fuzz-all
mkdir -p "$logs"
bash tools/disk-guard.sh "фаззинг цілей"
cargo "$toolchain" fuzz build
all="$(cargo "$toolchain" fuzz list)"
if [ -n "${wanted// /}" ]; then
    targets=""
    for target in $wanted; do
        if ! echo "$all" | grep -qx "$target"; then
            echo "немає такої цілі: $target" >&2
            exit 2
        fi
        targets+="$target"$'\n'
    done
    targets="${targets%$'\n'}"
else
    targets="$all"
fi
echo "цілей: $(echo "$targets" | wc -l), по ${seconds} с, одночасно $jobs"
: > "$logs/summary.txt"
# Збірка вже є: cargo fuzz run лише перевіряє її під блокуванням каталогу збірки й запускає ціль.
echo "$targets" | xargs -P "$jobs" -I{} bash -c '
    start=$SECONDS
    code=0
    cargo '"$toolchain"' fuzz run "$1" -- -max_total_time='"$seconds"' > '"$logs"'/"$1".log 2>&1 || code=$?
    runs="$(grep -o "#[0-9]* *DONE" '"$logs"'/"$1".log | tail -1 | tr -dc 0-9)"
    echo "$1 код=$code $((SECONDS - start))s виконань=${runs:-?}"
' _ {} | sort | tee "$logs/summary.txt"
if grep -qv ' код=0 ' "$logs/summary.txt"; then
    echo "є падіння: див. $logs/ і fuzz/artifacts/" >&2
    exit 1
fi
echo "усі цілі без падінь"
