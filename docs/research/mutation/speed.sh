#!/usr/bin/env bash
# Час кожного тесту qrier-store без мутацій в умовах одного процесу мутаційного прогону: файли в
# пам'яті, кожен тест окремим процесом, два одночасно. Показує, що займає час однієї мутації.
# Запуск у контейнері: docker compose run --rm -T dev bash docs/research/mutation/speed.sh
# Результат: docs/research/data/mutation-test-times.txt
# Стан цього скрипта на c2f7d54 порівнював диск і пам'ять, FULL і OFF: дані в mutation-speed.txt.
set -uo pipefail

OUT="${SPEED_OUT:-docs/research/data/mutation-test-times.txt}"
REPEATS="${SPEED_REPEATS:-2}"
export CARGO_TARGET_DIR="${MUTATION_TARGET:-/mutation-target}/0"
export PROPTEST_DISABLE_FAILURE_PERSISTENCE=1
export PROPTEST_CASES=32
export PROPTEST_MAX_SHRINK_ITERS=0
export TMPDIR=/dev/shm/qrier-speed

# Як у run.sh; SPEED_OPT_DEPS=0 збирає залежності без оптимізації.
ARGS=()
[ "${SPEED_OPT_DEPS:-1}" = 1 ] && ARGS=(--config 'profile.dev.package."*".opt-level=2')
EXES="$(cargo test "${ARGS[@]}" -p qrier-store --locked --lib --tests --no-run --message-format=json-render-diagnostics 2> /dev/null | python3 tools/cargo-artifacts.py /dev/stdin tests qrier-store)"
[ -n "$EXES" ] || { echo "тести не зібрано" >&2; exit 1; }
cd crates/qrier-store || exit 1

# Один повтор. Вивід: мілісекунди, код виходу, файл тестів, назва тесту.
run_all() {
    local exe
    for exe in $EXES; do
        "$exe" --list 2> /dev/null | sed -n 's/: test$//p' \
            | grep -vxFf <("$exe" --list --ignored 2> /dev/null | sed -n 's/: test$//p') \
            | sed "s|^|$exe |"
    done | xargs -r -n 2 -P 2 bash -c '
        start=$(date +%s%N)
        code=0
        "$0" --exact "$1" > /dev/null 2>&1 || code=$?
        stem=${0##*/}
        echo "$((($(date +%s%N) - start) / 1000000)) $code ${stem%-*} $1"'
}

{
    echo "# commit=$(git -c safe.directory='*' rev-parse --short HEAD) rustc=$(rustc --version) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) логічних=$(nproc)"
    echo "# повтор|мс|код виходу|файл тестів|тест, за спаданням часу"
    for repeat in $(seq 1 "$REPEATS"); do
        rm -rf "$TMPDIR"
        mkdir -p "$TMPDIR"
        started=$(date +%s%N)
        results="$(run_all)"
        wall=$((($(date +%s%N) - started) / 1000000))
        rm -rf "$TMPDIR"
        echo "$results" | sort -k1,1nr | sed "s/^/$repeat /" | tr ' ' '|'
        echo "# повтор $repeat: тестів=$(echo "$results" | wc -l) невдалих=$(echo "$results" | awk '$2 != 0' | wc -l) стіна=${wall}мс сума=$(echo "$results" | awk '{ sum += $1 } END { print sum }')мс"
    done
} | tee "../../$OUT"
