#!/usr/bin/env bash
# Чому модельний тест не вкладається в таймаут. Три мутації, для яких це траплялося за випадкового зерна.
# Запуск у контейнері: docker compose run --rm -T dev bash docs/research/mutation/slow-mutants.sh
# Результат: docs/research/data/mutation-slow-mutants.txt
#
# Режими одного запуску тесту:
#   типово           один процес, скорочення випадку увімкнено
#   без_скорочення   PROPTEST_MAX_SHRINK_ITERS=0: час до першого падіння
#   навантаження     12 копій одночасно на 12 ядрах, наведено найдовшу
set -u

OUT="${1:-docs/research/data/mutation-slow-mutants.txt}"
LIMIT="${2:-1500}"
ROOT="$(pwd)"
LIST="$ROOT/docs/research/mutation/run.sh"
WORK=/tmp/slow-mutants
FIXED_SEED=0x51_5249_4552
export CARGO_TARGET_DIR=/mutation-target/slow
export PROPTEST_DISABLE_FAILURE_PERSISTENCE=1
TESTS="store_follows_the_model store_follows_the_model_with_tight_row_limits"

rm -rf "$WORK"
mkdir -p "$WORK"
(tar --exclude=./target --exclude=./.git --exclude=./fuzz --exclude=./dist -cf - .) | (cd "$WORK" && tar xf -)
cd "$WORK" || exit 1
find crates -type f -exec touch {} +

# Застосовує мутацію зі справжнього списку, щоб шаблон не дублювався тут.
mut() {
    local stem="${1#store/}"
    perl -0pi -e "$3" "crates/qrier-store/src/$stem.rs"
}

apply() {
    eval "$(grep -F "\"$1\"" "$LIST" | grep '^    mut store/')"
}

build() {
    EXE="$(cargo test -p qrier-store --locked --test model --no-run --message-format=json-render-diagnostics 2> /dev/null | python3 tools/cargo-artifacts.py /dev/stdin tests qrier-store)"
}

# Друкує «секунд|код».
run_once() {
    local start=$SECONDS code=0
    (cd crates/qrier-store && timeout -k 5 "$LIMIT" "$EXE" --exact "$1" > /dev/null 2>&1) || code=$?
    echo "$((SECONDS - start))|$code"
}

run_unshrunk() {
    local start=$SECONDS code=0
    (cd crates/qrier-store && PROPTEST_MAX_SHRINK_ITERS=0 timeout -k 5 "$LIMIT" "$EXE" --exact "$1" > /dev/null 2>&1) || code=$?
    echo "$((SECONDS - start))|$code"
}

run_loaded() {
    local start=$SECONDS code=0 pids="" pid
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        (cd crates/qrier-store && timeout -k 5 "$LIMIT" "$EXE" --exact "$1" > /dev/null 2>&1) &
        pids="$pids $!"
    done
    for pid in $pids; do
        wait "$pid" || code=$?
    done
    echo "$((SECONDS - start))|$code"
}

measure() {
    local label="$1" seed="$2" test
    build
    if [ -z "$EXE" ]; then
        echo "$label|$seed|не зібрано|||"
        return
    fi
    for test in $TESTS; do
        echo "$label|$seed|$test|типово|$(run_once "$test")"
        echo "$label|$seed|$test|без_скорочення|$(run_unshrunk "$test")"
        echo "$label|$seed|$test|навантаження|$(run_loaded "$test")"
    done
}

# Шукає перше зерно, за якого тест ловить мутацію, бо на фіксованому зерні він її може не ловити.
find_seed() {
    local label="$1" seed result test
    for seed in 1 2 3 4 5 6 7 8 9 10 11 12; do
        perl -pi -e "s/RngSeed::Fixed\([0-9a-fx_]+\)/RngSeed::Fixed($seed)/" crates/qrier-store/tests/model.rs
        build
        for test in $TESTS; do
            result="$(run_once "$test")"
            echo "$label|$seed|$test|пошук зерна|$result"
            if [ "${result#*|}" != 0 ]; then
                echo "$label|$seed|$test|без_скорочення|$(run_unshrunk "$test")"
                echo "$label|$seed|$test|навантаження|$(run_loaded "$test")"
            fi
        done
    done
    perl -pi -e "s/RngSeed::Fixed\([0-9a-fx_]+\)/RngSeed::Fixed($FIXED_SEED)/" crates/qrier-store/tests/model.rs
}

{
    echo "# Час модельних тестів під мутаціями. Межа ${LIMIT} с, 32 випадки на запуск."
    echo "# commit=$(git -C "$ROOT" -c safe.directory='*' rev-parse HEAD) rustc=$(rustc --version) nproc=$(nproc)"
    echo "# код: 0 пройшов, 101 упав, 124 або 137 не вклався"
    echo "# мутація|зерно|тест|режим|секунд|код"
    measure "без мутації" "$FIXED_SEED"
    for name in \
        "deliver_first: стан наявної сесії не зберігається" \
        "ліва частина дірки втрачається" \
        "inbox у порядку надходження"; do
        tar -cf /tmp/slow-orig.tar crates/qrier-store/src
        apply "$name"
        measure "$name" "$FIXED_SEED"
        find_seed "$name"
        tar -xf /tmp/slow-orig.tar
        find crates -type f -exec touch {} +
    done
} > "$ROOT/$OUT"
cat "$ROOT/$OUT"
