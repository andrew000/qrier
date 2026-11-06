#!/usr/bin/env bash
# Час усіх тестів qrier-store без мутацій за різних умов мутаційного режиму (ADR-0035).
# Запуск у контейнері: docker compose run --rm -T dev bash docs/research/mutation/speed.sh
# Результат: docs/research/data/mutation-speed.txt
set -uo pipefail

OUT=docs/research/data/mutation-speed.txt
REPEATS="${SPEED_REPEATS:-2}"
export CARGO_TARGET_DIR="${MUTATION_TARGET:-/mutation-target}/0"
export PROPTEST_DISABLE_FAILURE_PERSISTENCE=1
SHM=/dev/shm/qrier-speed
DISK=/tmp/qrier-speed

EXES="$(cargo test -p qrier-store --locked --lib --tests --no-run 2>&1 | sed -n 's/^ *Executable .*(\(.*\))$/\1/p')"
[ -n "$EXES" ] || { echo "тести не зібрано" >&2; exit 1; }
cd crates/qrier-store || exit 1

# Усі тести двома потоками, як один процес мутаційного прогону. Вивід: секунди, кількість невдалих файлів.
run_all() {
    local tmp="$1" start=$SECONDS failed=0 exe
    rm -rf "$tmp"
    mkdir -p "$tmp"
    for exe in $EXES; do
        TMPDIR="$tmp" "$exe" --test-threads=2 --skip every_setting_of_the_file_is_in_force > /dev/null 2>&1 || failed=$((failed + 1))
    done
    rm -rf "$tmp"
    echo "$((SECONDS - start)) $failed"
}

{
    echo "# commit=$(git -c safe.directory='*' rev-parse --short HEAD) rustc=$(rustc --version) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) логічних=$(nproc)"
    echo "# повтор|файли тестів|synchronous|секунд|невдалих файлів"
    for repeat in $(seq 1 "$REPEATS"); do
        echo "$repeat|диск|FULL|$(unset QRIER_TEST_SYNC_OFF; run_all "$DISK" | tr ' ' '|')"
        echo "$repeat|диск|OFF|$(export QRIER_TEST_SYNC_OFF=1; run_all "$DISK" | tr ' ' '|')"
        echo "$repeat|пам'ять|FULL|$(unset QRIER_TEST_SYNC_OFF; run_all "$SHM" | tr ' ' '|')"
        echo "$repeat|пам'ять|OFF|$(export QRIER_TEST_SYNC_OFF=1; run_all "$SHM" | tr ' ' '|')"
    done
    # Перемикач справді діє: тест читання PRAGMA має впасти з ним і пройти без нього.
    deniable="$(echo "$EXES" | grep '/deniable-')"
    if QRIER_TEST_SYNC_OFF=1 TMPDIR=/tmp "$deniable" --exact every_setting_of_the_file_is_in_force > /dev/null 2>&1; then
        echo "# перемикач: тест пройшов, перемикач НЕ діє"
    else
        echo "# перемикач: із QRIER_TEST_SYNC_OFF тест читання PRAGMA падає"
    fi
    if env -u QRIER_TEST_SYNC_OFF TMPDIR=/tmp "$deniable" --exact every_setting_of_the_file_is_in_force > /dev/null 2>&1; then
        echo "# без перемикача: тест читання PRAGMA проходить"
    else
        echo "# без перемикача: тест упав"
    fi
} | tee "../../$OUT"
